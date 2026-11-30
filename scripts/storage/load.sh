#!/bin/sh
# Storage scorecard axis "load": sustained txgen load on the datadir import.sh
# left (docs/ARCHITECTURE.md, "Storage scorecard"; docs/REAL_STATE.md).
#   scripts/storage/load.sh <impl> <dataset>
#   CPUS=0-7 MEM_CAP=24G COLD=1 scripts/storage/load.sh tempolang bloat10g
# Both implementations run the same way: the imported datadir is copied
# (unmeasured) to $SD/dd/load-<impl>-<dataset>, regenesis writes the
# one-validator devnet genesis of startup.sh into the copy, and the node runs as
# a lone validator (consensus on 127.0.0.1:8000, HTTP RPC on $PORT) with the
# argv of tempo's bench-e2e.nu (scripts/storage/txgen.nu node-args: its base
# args and E2E_LOCAL_RETH_ARGS, each one the binary lacks dropped and logged),
# taskset -c $CPUS, MEM_CAP and COLD as every axis. The copy is deleted after.
# Then two txgen phases of DURATION s (default 90) at TPS offered (default
# 50000), bench-e2e.nu's PRESET (default tip20) through its own
# txgen-run-preset-pipeline (txgen.nu pipeline; accounts funded by the dump,
# each phase its own 1,000, below):
#   cold  right after the node answers (COLD=1: page cache dropped at start)
#   warm  on the same running node, right after cold
# (PHASES: the phases to run, default "cold warm"; PHASES=cold for a node
# whose warm phase is not a number, docs/REAL_STATE.md "Ceiling")
# Mixed presets (a mix of two or more entries, e.g. PRESET=public-mix): tempo's
# pipeline reads mix weights as gas shares through txgen's --gas-weighted-mix,
# which samples gas with eth_simulateV1; tempolang's RPC has none, so the flag
# is dropped for both implementations (the wrapper below) and, with LOAD_MIX=gas
# (the default), the spec runs from a copy of tempo's txgen assets in
# $out/txgen whose mix weights mixw.py turned into count weights proportional
# to share / gas per transaction (its GAS table, each entry's source beside it;
# LOAD_MIX_GAS="entry=gas,..." overrides), so the included gas shares are the
# preset's and both implementations get the same stream. The derived weights
# go to stderr and $out/mix-weights. LOAD_MIX=count runs the preset's weights
# as counts. A one-entry preset (tip20) runs unchanged either way. A preset
# that deploys fixtures in its setup (public-mix and its family, the vault
# presets: txgen.nu fixture-preset) runs once per node, so it takes PHASES=cold
# (its default), TXGEN_PIPES=1 and WORKLOAD=hot; it needs the dataset's chain
# 1337 with T10+ (zone portals) and nonzero bloat, as tempo's pipeline checks.
# Per phase, from the node's own blocks over RPC (load_sum.py; txgen's report
# exists only when every transaction was included): tps, mgas_s, block time
# p50/p99 over the blocks after the first 5, read_b_per_tx: bytes the
# block device holding the datadir read over the phase per included tx (read
# amplification: the state bytes a payment costs from disk), and cpu_us_tx and
# cpu_cores: the node cgroup's CPU (cpu.stat usage_usec, sampled every SB_TICK
# s over the phase) between the first and the last block tps counts, per
# transaction tps counts and per second of its span (null without a cgroup).
# The run's cpu_ms_life is the cgroup's CPU over the node's whole life
# (startup, every phase, drains and the chain's read): the metric named
# cpu_ms before 2026-11-30. Needs
# TXGEN_TEMPO_BIN, TXGEN_BENCH_BIN, nu >= 0.117.0 and uv (setup.sh bin
# installs both into $SD/bin, first on PATH here; without them the load stops
# before the node starts); the reference's source at $SD/src/tempo.
# A node that ends on its own before the harness stops it (a halt, a crash, a
# signal) is reported as such: "the node exited during <phase> (status N)" on
# stderr with its log's last lines, load_<phase> node_exited 1, the phases
# after it skipped, and load node_exit N (null when the node ran to the stop).
# Without it a node gone mid-phase looked like a txgen fault: every send
# refused, and txgen-<phase>.log's first lines ("count=Some(0)", "Total Sent:
# 0") are only the pipeline's setup check, printed by every phase.
# WORKLOAD=cold: the cold-heavy load (docs/ENGINE.md section 2) instead of
# the scoreboard's hot one (WORKLOAD=hot, the default, unchanged): the same
# preset with its recipients drawn uniformly from the dump's unsignable
# bloat holders (holders.py: [SIGNABLE, HOLDERS), ~41.9M at 10 GiB, ~419M at
# 100 GiB, each holding every token), so each transfer reads and writes one
# cold balance slot and one never-read TIP-403 receive-policy slot, and its
# senders from LOAD_ACCOUNTS (default SIGNABLE / 2: 5,000 of a dump's
# 10,000) of the signable holders per phase. The same spec and seed drive
# both implementations. Its metrics are axes coldload, coldload_cold and
# coldload_warm, and its phases are measured from the first block with a
# transaction (LOAD_TRIM_IDLE=1: txgen derives each sender's key, ~2 ms
# apiece, before sending, so the first blocks after the phase starts are
# empty for ~10 s).
# TXGEN_SSH=<user@host>: txgen on another box (two-box mode, for offered
# rates one box's spare cores cannot generate): the node's RPC and metrics
# bind NODE_HTTP_ADDR (default 0.0.0.0 in this mode, else 127.0.0.1), and
# each pipeline runs on that host over ssh (BatchMode) against
# http://TXGEN_NODE_HOST:PORT, TXGEN_NODE_HOST being this box's address as the
# txgen box reaches it. The txgen box needs the same paths as this one: the
# checkout ($SB_ROOT), $SD/src/tempo, TXGEN_TEMPO_BIN, TXGEN_BENCH_BIN, nu
# and uv on PATH; $out (specs and wrappers) is copied there before each
# phase and its reports copied back after. TXGEN_CPUS then names the txgen
# box's cores. Every result gets load txgen_remote 1 (0 on this box).
# Two-box setup: the txgen box needs sshd reachable from this box (key-only;
# boxes whose sshd is masked can bind it to their public address and allow
# only this box), and its firewall must admit the node's RPC and metrics
# source ports from this box when those ports are NOTRACKed (untracked
# replies match no ESTABLISHED rule).
set -eu
. "$(dirname "$0")/lib.sh"; . "$(dirname "$0")/impl.sh"
impl=$1; ds=$2
bin=$(impl_bin "$impl"); src=$(impl_datadir "$impl" "$ds")
case ${CPUS:-} in *-*) [ -n "${TXGEN_CPUS:-}" ] || TXGEN_CPUS=$(( ${CPUS#*-} + 1 ))-$(( ${CPUS#*-} * 2 + 1 - ${CPUS%-*} )) ;; esac
export TXGEN_CPUS=${TXGEN_CPUS:-}
# TXGEN_PIPES (default 1): txgen pipelines (generate | bench send) per phase,
# run side by side. One pipeline offers at most ~40-55k tx/s on 8 cores
# (generate's single driver thread and bench send's per-request cost, both
# ~50-60 us of CPU per tx; txgen has no JSON-RPC batching), so higher offered
# rates take several. Pipeline i gets TPS/TXGEN_PIPES, its own LOAD_ACCOUNTS
# senders (below), generate's seed + i, and the i-th contiguous share of
# TXGEN_CPUS (a taskset list, e.g. 8-23 or 8-15,32-39). TXGEN_SEND_ARGS: extra
# arguments for bench send (e.g. "--max-pending 0": no inclusion tracking,
# which otherwise holds the offered rate near what the node includes).
# TXGEN_PIPES=1 with TXGEN_SEND_ARGS unset runs as before, less bench send's
# receipt metrics (below).
TXGEN_PIPES=${TXGEN_PIPES:-1}; TXGEN_SEND_ARGS=${TXGEN_SEND_ARGS:-}
# bench send's receipt metrics (fetched after the send; bench-core's
# collector can panic there, exiting the pipeline nonzero) feed only its own
# report, which nothing here reads: off when this bench send has the switch
# and TXGEN_SEND_ARGS does not set it (LOAD_RECEIPT_METRICS=1 keeps them).
# Each pipeline's exit status and its sent/s are reported (load_offer.py:
# pipes_died, pipes_failed, p<i>_sent_tps); one pipeline's exit never stops
# the others or the phase.
case "${LOAD_RECEIPT_METRICS:-0} $TXGEN_SEND_ARGS" in
  1\ * | *collect-receipt-metrics*) ;;
  *) ! "${TXGEN_BENCH_BIN:-bench}" send --help 2> /dev/null | grep -q -- --collect-receipt-metrics || TXGEN_SEND_ARGS="$TXGEN_SEND_ARGS --collect-receipt-metrics=false" ;;
esac
case $TXGEN_PIPES in '' | *[!0-9]* | 0) sb_die "load: TXGEN_PIPES must be a positive integer" ;; esac
# pipe_cpus i: pipeline i's share of TXGEN_CPUS (empty: no pinning)
pipe_cpus() {
  [ -n "$TXGEN_CPUS" ] || return 0
  [ "$TXGEN_PIPES" -gt 1 ] || { echo "$TXGEN_CPUS"; return 0; }
  echo "$TXGEN_CPUS" | tr ',' '\n' | awk -F- -v i="$1" -v n="$TXGEN_PIPES" '
    NF { for (c = $1; c <= ($2 == "" ? $1 : $2); c++) l[k++] = c }
    END { if (k < n) exit 1; a = int(i * k / n); b = int((i + 1) * k / n)
          for (j = a; j < b; j++) printf "%s%s", (j > a ? "," : ""), l[j]; print "" }'
}
PORT=${PORT:-18545}; TPS=${TPS:-50000}; DURATION=${DURATION:-90}; PRESET=${PRESET:-tip20}
READY_TIMEOUT=${READY_TIMEOUT:-1800}
WORKLOAD=${WORKLOAD:-hot}; ax=load; [ "$WORKLOAD" != cold ] || ax=coldload
[ -d "$src" ] && [ -n "$bin" ] || { sb_emit $ax "$impl" "$ds" supported 0 bool; exit 0; }
# txgen's pipeline (lib.sh SB_NU_MIN): an older nu failed in txgen.nu's
# "source bench-e2e.nu" with its error in argv.removed and nothing on stderr
PATH=$SD/bin:$PATH; export PATH
sb_nu_ok || sb_die "load: txgen's pipeline needs nu >= $SB_NU_MIN, found $(nu --version 2> /dev/null || echo none) (scripts/storage/setup.sh bin installs it into $SD/bin)"
command -v uv > /dev/null || sb_die "load: txgen's pipeline needs uv (tempo's helpers.nu runs uv run ... yq; scripts/storage/setup.sh bin installs it into $SD/bin)"
SB_IMPL_VERSION=$(sb_impl_version "$impl" "$bin")
sb_counts "$SD/$ds"; bloat_mib=$(( ${DUMP_BYTES:-0} / 1048576 ))
# txgen sizes its existing-recipients pool (fixture presets: public-mix's
# transfers and mints) as generate-state-bloat's accounts per token for
# --bloat-mib, so that must be the size the dump was generated with, not its
# file size: the file also holds chunk headers and the filled 3M-entry
# nonce ring (366 MiB), which put ~3.5% of recipients past the dump's
# holders at 10 GiB, at zero balances: their 0 -> x TIP-1060 credit (245,000
# gas) pushed transfers to the 300,000 gas limit and every memo transfer to
# them out of gas. The dump's holder count gives the exact size back:
# floor((HOLDERS * TOKENS * 64 + TOKENS * 104) / 2^20), whose accounts per
# token never exceed HOLDERS.
if [ -f "$SD/$ds/state_bloat.bin" ]; then
  hv=$(python3 -I "$SB_ROOT/scripts/storage/holders.py" "$SD/$ds/state_bloat.bin" "${SIGNABLE:-10000}") ||
    sb_die "load: no holders in $SD/$ds/state_bloat.bin"
  eval "$hv"
  bloat_mib=$(( (HOLDERS * TOKENS * 64 + TOKENS * 104) / 1048576 ))
fi
mkdir -p "$SD/logs"; log=$SD/logs/load-$impl-$ds-$(date +%s).log; out=$log.d; mkdir -p "$out"
# LOAD_LOGFILE=<file>: this run's node log path written there (its outputs are
# in <log>.d), for a caller that runs several loads (scripts/engine/xe_box.sh)
[ -z "${LOAD_LOGFILE:-}" ] || echo "$log" > "$LOAD_LOGFILE"
url=http://127.0.0.1:$PORT
TXGEN_SSH=${TXGEN_SSH:-}
if [ -n "$TXGEN_SSH" ]; then
  [ -n "${TXGEN_NODE_HOST:-}" ] || sb_die "load: TXGEN_SSH needs TXGEN_NODE_HOST (this box's address as the txgen box reaches it)"
  NODE_HTTP_ADDR=${NODE_HTTP_ADDR:-0.0.0.0}; turl=http://$TXGEN_NODE_HOST:$PORT; thost=$TXGEN_NODE_HOST
  ssh -o BatchMode=yes "$TXGEN_SSH" true || sb_die "load: ssh $TXGEN_SSH failed"
else
  NODE_HTTP_ADDR=${NODE_HTTP_ADDR:-127.0.0.1}; turl=$url; thost=127.0.0.1
fi
[ -z "$(sb_head "$url")" ] || sb_die "load: something already answers on $url"
nd=$(impl_lone_devnet "$ds" "$log")
dd=$SD/dd/load-$impl-$ds
rm -rf "$dd"; cp -a "$src" "$dd"
"$bin" regenesis --chain "$nd/genesis.json" --datadir "$dd" --sync-validator-config-v2 > "$log.regenesis" 2>&1 ||
  sb_die "load: regenesis failed ($log.regenesis)"
"$bin" --version > /dev/null 2>&1 || :
# txgen-tempo without --gas-weighted-mix, for both implementations: the
# pipeline always passes it, and it only reweights a mix from eth_simulateV1
# samples (tempolang's validator RPC has no eth_simulateV1). A one-template
# preset (tip20: tip20_weight=1.0, the rest 0) generates the same stream
# either way; a mixed preset runs with count weights mixw.py derived from its
# gas shares instead (LOAD_MIX, header; the spec rewrite after render-spec).
# Its generate gets --signing-workers TXGEN_WORKERS (default: the CPUs of its
# pipeline's share of TXGEN_CPUS, or of the host's online CPUs over
# TXGEN_PIPES when unpinned, at least 1; txgen's own default of 2 signs about
# 1,400 tx/s, under what either node includes), and txgen runs on TXGEN_CPUS
# (default: the cores after CPUS's, off the node's).
# pipe_dir i: pipeline i's wrappers (pipeline 0's in $out itself)
pipe_dir() { if [ "$1" = 0 ]; then echo "$out"; else echo "$out/p$1"; fi; }
i=0
while [ $i -lt "$TXGEN_PIPES" ]; do
  pd=$(pipe_dir $i); mkdir -p "$pd"
  pc=$(pipe_cpus $i) || sb_die "load: TXGEN_CPUS=$TXGEN_CPUS has fewer CPUs than TXGEN_PIPES=$TXGEN_PIPES"
  # its signing workers: TXGEN_WORKERS, else one per CPU of its share
  if [ -n "${TXGEN_WORKERS:-}" ]; then pw=$TXGEN_WORKERS
  elif [ -n "$pc" ]; then pw=$(echo "$pc" | tr ',' '\n' | awk -F- 'NF { n += ($2 == "" ? 1 : $2 - $1 + 1) } END { print n + 0 }')
  else pw=$(( $(nproc) / TXGEN_PIPES )); fi
  [ "$pw" -ge 1 ] || pw=1
  # generate's --seed moved by i (each pipeline its own stream)
  cat > "$pd/txgen-tempo" << EOF
#!/bin/sh
g=0; sd=0; for a; do shift; [ \$sd = 0 ] || a=\$((a + $i)); sd=0; [ "\$a" != --seed ] || sd=1; [ "\$a" = --gas-weighted-mix ] || set -- "\$@" "\$a"; [ "\$a" != generate ] || g=1; done
[ \$g = 0 ] || set -- "\$@" --signing-workers $pw
exec ${pc:+taskset -c $pc} "$TXGEN_TEMPO_BIN" "\$@"
EOF
  if [ "$TXGEN_PIPES" = 1 ]; then
    cat > "$pd/bench" << EOF
#!/bin/sh
[ "\$1" != send ] || set -- "\$@" $TXGEN_SEND_ARGS
exec ${pc:+taskset -c $pc} "$TXGEN_BENCH_BIN" "\$@"
EOF
  else
    # With several pipelines no timed send (the one without --drain-timeout)
    # starts before every pipeline's generate has fetched its nonces: each
    # holds its stream until its generate's first transaction (after that
    # fetch) and every other pipeline's have arrived (a node slow to answer
    # under the first pipeline's load timed the others' nonce fetches out).
    mkdir -p "$out/bar"
    cat > "$pd/bench" << EOF
#!/bin/sh
[ "\$1" != send ] || set -- "\$@" $TXGEN_SEND_ARGS
m=0; [ "\$1" != send ] || m=1; for a; do [ "\$a" != --drain-timeout ] || m=0; done
[ \$m = 1 ] || exec ${pc:+taskset -c $pc} "$TXGEN_BENCH_BIN" "\$@"
{ IFS= read -r l; r=\$?; k=\$(ls '$out/bar' | grep -c '[.]$i\$'); touch '$out/bar/'\$k.$i; t=0
  while [ \$(ls '$out/bar' | grep -c "^\$k[.]") -lt $TXGEN_PIPES ] && [ \$t -lt 1200 ]; do sleep 0.1; t=\$((t + 1)); done
  [ \$r != 0 ] || { printf '%s\\n' "\$l"; exec cat; }; } | ${pc:+taskset -c $pc} "$TXGEN_BENCH_BIN" "\$@"
EOF
  fi
  chmod +x "$pd/bench" "$pd/txgen-tempo"
  i=$((i + 1))
done
# tempo's txgen pipeline runs `ulimit -Sn unlimited`, which bash refuses
# where the hard nofile limit is finite (always for root: boxes); `hard` is
# what it asks for. Patched in the checkout setup.sh made (both stages).
_h=$SD/src/tempo/contrib/bench/txgen/helpers.nu
! grep -q 'ulimit -Sn unlimited' "$_h" 2> /dev/null || sed -i 's/ulimit -Sn unlimited/ulimit -Sn hard/' "$_h"
tnu() { (cd "$SD/src/tempo" && nu -I "$SD/src/tempo" "$SB_ROOT/scripts/storage/txgen.nu" "$@"); }
# ttnu: tnu where txgen runs (TXGEN_SSH: on that box, each argument single-quoted; none holds a quote)
ttnu() {
  [ -n "$TXGEN_SSH" ] || { tnu "$@"; return; }
  _q=; for _a; do _q="$_q '$_a'"; done
  ssh -o BatchMode=yes "$TXGEN_SSH" "cd '$SD/src/tempo' && PATH='$PATH' TXGEN_TEMPO_BIN='$TXGEN_TEMPO_BIN' TXGEN_BENCH_BIN='$TXGEN_BENCH_BIN' nu -I '$SD/src/tempo' '$SB_ROOT/scripts/storage/txgen.nu'$_q"
}
tnu node-args --tempo-bin "$bin" --genesis "$nd/genesis.json" --datadir "$dd" --log-dir "$out/node" \
  --keys "$nd/127.0.0.1:8000" --http-port "$PORT" --http-addr "$NODE_HTTP_ADDR" > "$out/argv.raw" 2> "$out/argv.removed"
awk 'f; /^ARGV$/ { f = 1 }' "$out/argv.raw" > "$out/argv"; [ -s "$out/argv" ] || sb_die "load: no node argv ($out/argv.raw)"
spec=$(tnu render-spec --preset "$PRESET" --out-dir "$out" | tail -n 1)
# A mixed preset (header, LOAD_MIX): its mix as count weights from its gas
# shares, in a copy of the txgen assets (the pipeline reads the vault and zone
# presets beside the spec, and keys on the spec's file name)
LOAD_MIX=${LOAD_MIX:-gas}
case $LOAD_MIX in gas | count) ;; *) sb_die "load: LOAD_MIX is gas or count" ;; esac
mixed=$(python3 -I "$SB_ROOT/scripts/storage/mixw.py" --check "$spec") || sb_die "load: cannot read the mix of $spec"
if [ "$mixed" = 1 ] && [ "$LOAD_MIX" = gas ]; then
  [ "$(basename "$(dirname "$spec")")" = presets ] || sb_die "load: LOAD_MIX=gas needs a preset from tempo's presets directory, not $spec"
  rm -rf "$out/txgen"; cp -a "$(dirname "$(dirname "$spec")")" "$out/txgen"
  python3 -I "$SB_ROOT/scripts/storage/mixw.py" "$spec" "$out/txgen/presets/$(basename "$spec")" > "$out/mix-weights" ||
    sb_die "load: no count weights for $PRESET (LOAD_MIX_GAS, scripts/storage/mixw.py)"
  spec=$out/txgen/presets/$(basename "$spec")
  sed "s/^/storage: load $impl $ds $PRESET mix: /" "$out/mix-weights" >&2
fi
base_spec=$spec
# A preset with fixtures in its setup runs once per node (header)
if [ "$(tnu fixture-preset --preset "$PRESET" | tail -n 1)" = 1 ]; then
  PHASES=${PHASES:-cold}
  case " $PHASES " in *" warm "*) sb_die "load: PRESET=$PRESET deploys its fixtures once per node: PHASES=cold only" ;; esac
  [ "$TXGEN_PIPES" = 1 ] || sb_die "load: PRESET=$PRESET needs TXGEN_PIPES=1 (its setup runs once)"
  [ "$WORKLOAD" = hot ] || sb_die "load: PRESET=$PRESET runs with WORKLOAD=hot only"
fi
# Each phase signs from its own LOAD_ACCOUNTS (txgen.nu pipeline's --accounts,
# 1,000) of the dump's signable accounts: generate-state-bloat derives the
# first 10,000 of txgen's mnemonic and gives every holder BLOAT_BALANCE of
# each token (setup.sh), and a TIP-20 transfer pays ~5,230 pathUSD in fees
# (txgen admits one only while 30,000 are left). On bloat10g (1,000,000 each)
# 1,000 senders carry ~191k transactions, which Rust tempo spends in ~20 s;
# bloat10gf (16,777,215 each) carries ~3.2M per 1,000 senders, so neither
# implementation runs out in a 90 s phase. Phase k (cold 0, warm 1) uses
# accounts [k * LOAD_ACCOUNTS, (k + 1) * LOAD_ACCOUNTS): cold is
# bench-e2e.nu's own range, warm the same spec with the users pool moved
# (txgen's include + merge, same file name so the pipeline sees the same
# preset). With TXGEN_PIPES=N, pipeline i of phase k signs from slot
# j = k * N + i, accounts [j * LOAD_ACCOUNTS, (j + 1) * LOAD_ACCOUNTS): every
# pipeline its own senders (2 * N * LOAD_ACCOUNTS of the dump's 10,000; at
# 150k tx/s for 90 s a phase needs ~4,200 senders on bloat10gf; WORKLOAD=cold's
# default LOAD_ACCOUNTS is half the signable holders, so with pipelines set
# LOAD_ACCOUNTS to at most SIGNABLE / (2 * TXGEN_PIPES)).
# funding_failures counts a phase's insufficient-funds rejections
# ("insufficient funds for gas * price + value", -32003).
# WORKLOAD=cold (above): the rendered spec under an overlay of the same name
# (the pipeline keys on it) whose recipients are the dump's unsignable
# holders, checked against the dump first; SIGNABLE is the dataset's
# --signable-count (its counts file; generate-state-bloat's 10,000 without)
case $WORKLOAD in
hot) ;;
cold)
  [ -f "$SD/$ds/state_bloat.bin" ] || sb_die "load: WORKLOAD=cold needs the dataset's dump ($SD/$ds/state_bloat.bin)"
  sg=${SIGNABLE:-10000}
  LOAD_ACCOUNTS=${LOAD_ACCOUNTS:-$((sg / 2))}
  [ $((LOAD_ACCOUNTS * 2)) -le "$sg" ] || sb_die "load: WORKLOAD=cold: two phases of LOAD_ACCOUNTS=$LOAD_ACCOUNTS senders need more than the dump's $sg signable holders"
  mkdir -p "$out/cold"
  printf 'include:\n  - %s\nmerge:\n  address_pools:\n    bloat_holders:\n      fast:\n        seed: "test test test test test test test test test test test junk"\n        range:\n          - %s\n          - %s\n  templates:\n    tip20_transfer:\n      call:\n        args:\n          - address_pool:\n              pool: bloat_holders\n              select: random\n          - 1\n' \
    "$spec" "$sg" "$HOLDERS" > "$out/cold/$(basename "$spec")"
  spec=$out/cold/$(basename "$spec")
  export LOAD_TRIM_IDLE=${LOAD_TRIM_IDLE:-1}
  ;;
*) sb_die "load: WORKLOAD is hot or cold" ;;
esac
# TXGEN_VALID_SECS (unset: the preset's own valid_for_secs, tip20's 10 s):
# every expiring template's validity window, 1 to 30 s (txgen's bound), in an
# overlay of the same name. The expiring-nonce ring (3,000,000 entries from
# T11, TIP-1093) refuses a transaction while the slot at its pointer holds a
# hash not yet expired, so expiring traffic sustains at most 3,000,000 /
# window tx/s: 300k at 10 s, 750k at 4 s, 1.5M at 2 s (docs/ENGINE.md
# section 10). A TPS past that for the window is reported, not refused.
win=$(awk '/^[[:space:]]+valid_for_secs:/ { v = $2 + 0; if (v > m) m = v } END { print m + 0 }' "$base_spec")
if [ -n "${TXGEN_VALID_SECS:-}" ]; then
  case $TXGEN_VALID_SECS in *[!0-9]*) sb_die "load: TXGEN_VALID_SECS must be a whole number of seconds" ;; esac
  [ "$TXGEN_VALID_SECS" -ge 1 ] && [ "$TXGEN_VALID_SECS" -le 30 ] || sb_die "load: TXGEN_VALID_SECS must be 1 to 30 (txgen's bound)"
  vt=$(awk '/^[^[:space:]#]/ { t = ($0 ~ /^templates:/) } t && /^  [A-Za-z0-9_-]+:[[:space:]]*$/ { n = $1; sub(/:$/, "", n) }
    t && n != "" && /^[[:space:]]+valid_for_secs:/ { print n; n = "" }' "$base_spec")
  [ -n "$vt" ] || sb_die "load: TXGEN_VALID_SECS: no template of $base_spec sets valid_for_secs"
  mkdir -p "$out/valid"
  { printf 'include:\n  - %s\nmerge:\n  templates:\n' "$spec"
    for t in $vt; do printf '    %s:\n      valid_for_secs: %s\n' "$t" "$TXGEN_VALID_SECS"; done; } > "$out/valid/$(basename "$spec")"
  spec=$out/valid/$(basename "$spec"); win=$TXGEN_VALID_SECS
  echo "storage: load $impl $ds $PRESET: valid_for_secs $win ($(echo $vt))" >&2
fi
[ "$win" = 0 ] || [ $((TPS * win)) -le 3000000 ] ||
  echo "storage: load $impl $ds: TPS=$TPS x valid_for_secs=$win exceeds the expiring-nonce ring's 3,000,000 entries: expiring transactions sustain at most $((3000000 / win)) tx/s (ExpiringNonceSetFull past it); TXGEN_VALID_SECS=$((3000000 / TPS)) or less fits" >&2
LOAD_ACCOUNTS=${LOAD_ACCOUNTS:-1000}
[ $((2 * TXGEN_PIPES * LOAD_ACCOUNTS)) -le ${LOAD_FUNDED:-${SIGNABLE:-10000}} ] ||
  sb_die "load: 2 * TXGEN_PIPES * LOAD_ACCOUNTS exceeds the dump's ${LOAD_FUNDED:-${SIGNABLE:-10000}} funded senders"
# slot_spec j: the spec signing from slot j (slot 0: the rendered spec itself)
slot_spec() {
  [ "$1" != 0 ] || { echo "$spec"; return; }
  if [ "$1" = 1 ]; then _d=$out/warm; else _d=$out/slot$1; fi
  mkdir -p "$_d"
  printf 'include:\n  - %s\nmerge:\n  accounts:\n    users:\n      range:\n        - %s\n        - %s\n' \
    "$spec" $(($1 * LOAD_ACCOUNTS)) $((($1 + 1) * LOAD_ACCOUNTS)) > "$_d/$(basename "$spec")"
  echo "$_d/$(basename "$spec")"
}
set --; while IFS= read -r a || [ -n "$a" ]; do set -- "$@" "$a"; done < "$out/argv"
SB_DIR=$dd sb_start "$log" "$bin" "$@"
# tempolang's validator (and the workers it forks) runs as sx_validator_full
# with the lone devnet's key directory in its argv, not the datadir: stop every
# process naming either
reap() {
  for _p in "$dd" "$nd/127.0.0.1:8000"; do pkill -f -- "$_p" 2> /dev/null || :; done; sleep 1
  for _p in "$dd" "$nd/127.0.0.1:8000"; do pkill -9 -f -- "$_p" 2> /dev/null || :; done
}
stopped=0; trap '[ $stopped = 1 ] || sb_stop; reap; rm -rf "$dd"' EXIT
# node_gone <when>: 1 while the node runs; else 0, its exit status kept in
# NODE_EXIT and reported once
NODE_EXIT=
node_gone() {
  ! kill -0 "$SB_PID" 2> /dev/null || return 1
  if [ -z "$NODE_EXIT" ]; then
    NODE_EXIT=0; wait "$SB_PID" 2> /dev/null || NODE_EXIT=$?
    echo "storage: load $impl $ds: the node exited during $1 (status $NODE_EXIT; log $log):" >&2
    grep -v '^[PFV] ' "$log" | tail -n 5 >&2
  fi
  return 0
}
ok=0; end=$(( $(sb_now_ms) + READY_TIMEOUT * 1000 ))
while kill -0 "$SB_PID" 2> /dev/null && [ "$(sb_now_ms)" -lt $end ]; do
  sb_sample > /dev/null
  h=$(sb_head "$url"); [ -z "$h" ] || [ "$h" -lt 1 ] || { ok=1; break; }
  sleep "$SB_TICK"
done
[ $ok = 1 ] || ! node_gone startup || :
sb_emit $ax "$impl" "$ds" ok $ok bool
dev=$(sb_dev "$dd")
rsect() { awk -v d="$1" '$3 == d { print $6; exit }' /proc/diskstats; }
for phase in ${PHASES:-cold warm}; do
  [ $ok = 1 ] && ! node_gone "the gap before $phase" || break
  r0=$(rsect "$dev"); h0=$(sb_head "$url")
  ( while :; do sb_sample > /dev/null 2>&1 || :; sleep 1; done ) & smp=$!
  # the node cgroup's CPU over the phase, "<ms> <usage_usec>" every SB_TICK s,
  # for load_sum.py's cpu_us_tx (LOAD_CPU)
  cpf=$out/cpu-$phase; : > "$cpf"; cpp=
  if [ -n "${SB_CG:-}" ] && [ -r "$SB_CG/cpu.stat" ]; then
    ( while read -r _k _u < "$SB_CG/cpu.stat"; do [ "$_k" != usage_usec ] || echo "$(sb_now_ms) $_u"; sleep "$SB_TICK"; done ) > "$cpf" 2> /dev/null & cpp=$!
  fi
  k=0; [ $phase = cold ] || k=1
  i=0; pids=
  if [ -n "$TXGEN_SSH" ]; then
    _k=0; while [ $_k -lt $((2 * TXGEN_PIPES)) ]; do slot_spec $_k > /dev/null; _k=$((_k + 1)); done
    ssh -o BatchMode=yes "$TXGEN_SSH" "mkdir -p '$out' && rm -rf '$out/bar'" && tar -C "$out" -cf - --exclude=./node --exclude='./blocks-*' --exclude='./cpu-*' . |
      ssh -o BatchMode=yes "$TXGEN_SSH" "tar -C '$out' -xf -" || sb_die "load: copying $out to $TXGEN_SSH failed"
  fi
  while [ $i -lt "$TXGEN_PIPES" ]; do
    pd=$(pipe_dir $i); sfx=; [ $i = 0 ] || sfx=-p$i
    pspec=$(slot_spec $((k * TXGEN_PIPES + i)))
    ptps=$((TPS / TXGEN_PIPES + (i < TPS % TXGEN_PIPES ? 1 : 0)))
    ( TXGEN_TEMPO_BIN=$pd/txgen-tempo TXGEN_BENCH_BIN=$pd/bench ttnu pipeline --preset "$PRESET" --preset-path "$pspec" \
      --accounts "$LOAD_ACCOUNTS" --rpc-url "$turl" --metrics-url "http://$thost:$((PORT + 2))/metrics" --report-path "$out/report-$phase$sfx.json" \
      --tps "$ptps" --duration "$DURATION" --bloat-mib "$bloat_mib" --phase "$phase" --git-ref "$SB_IMPL_VERSION" \
      > "$out/txgen-$phase$sfx.log" 2>&1 && rc=0 || rc=$?; echo $rc > "$out/exit-$phase$sfx"
      [ $rc = 0 ] || echo "storage: load $impl $ds $phase: txgen pipeline $i exit $rc ($out/txgen-$phase$sfx.log)" >&2 ) &
    pids="$pids $!"; i=$((i + 1))
  done
  for _p in $pids; do wait "$_p" || :; done
  [ -z "$TXGEN_SSH" ] || ssh -o BatchMode=yes "$TXGEN_SSH" "cd '$out' && tar -cf - report-$phase*.json 2> /dev/null" | tar -C "$out" -xf - 2> /dev/null || :
  # drain: the phase ends when DRAIN_EMPTY (default 3) blocks in a row carry
  # no transaction (or after DRAIN_TIMEOUT s, default 300), so its backlog is
  # counted in it and the next phase starts on an empty pool (else its
  # transactions collide with the backlog's nonces: 6k of 1.5M included)
  dend=$(( $(sb_now_ms) + ${DRAIN_TIMEOUT:-300} * 1000 )); de=0; dl=$(sb_head "$url")
  while [ $de -lt ${DRAIN_EMPTY:-3} ] && [ "$(sb_now_ms)" -lt $dend ] && kill -0 "$SB_PID" 2> /dev/null; do
    sleep 0.2; dh=$(sb_head "$url"); [ -n "$dh" ] && [ "$dh" -gt "$dl" ] || continue
    while [ "$dl" -lt "$dh" ]; do
      dl=$((dl + 1))
      dn=$(curl -s -m 5 -X POST -H 'content-type: application/json' --data \
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockTransactionCountByNumber\",\"params\":[\"$(printf 0x%x "$dl")\"]}" "$url" |
        sed -n 's/.*"result":"\(0x[0-9a-fA-F]*\)".*/\1/p')
      if [ -n "$dn" ] && [ $((dn)) = 0 ]; then de=$((de + 1)); else de=0; fi
    done
  done
  # shellcheck disable=SC2086 # cpp: empty without a cgroup
  { kill "$smp" $cpp; wait "$smp" $cpp; } 2> /dev/null || :
  if node_gone "$phase"; then sb_emit "${ax}_$phase" "$impl" "$ds" node_exited 1 bool; break; fi
  r1=$(rsect "$dev")
  LOAD_CPU=$cpf python3 -I "$SB_ROOT/scripts/storage/load_sum.py" "$url" "$h0" $(( (r1 - r0) * 512 )) "$out/blocks-$phase" > "$out/sum-$phase" && sok=1 || sok=0
  [ $sok = 1 ] || { echo "storage: load $impl $ds $phase: no summary ($out/sum-$phase)" >&2; continue; }
  # submissions rejected for want of fee token (0 unless the phase outran its accounts' funding)
  sb_emit "${ax}_$phase" "$impl" "$ds" funding_failures "$(cat "$out/txgen-$phase.log" "$out"/txgen-$phase-p*.log 2> /dev/null | grep -c 'insufficient funds' || :)" 1
  # what txgen offered: every pipeline's bench send totals (its log's last
  # "Bench send completed" line), over DURATION, and each pipeline's sent/s;
  # pipes_died > 0 marks a phase in which a pipeline died during its send
  # (scripts/storage/load_offer.py)
  i=0; pl=
  while [ $i -lt "$TXGEN_PIPES" ]; do
    sfx=; [ $i = 0 ] || sfx=-p$i
    pl="$pl $out/txgen-$phase$sfx.log:$out/exit-$phase$sfx"; i=$((i + 1))
  done
  # shellcheck disable=SC2086
  python3 -I "$SB_ROOT/scripts/storage/load_offer.py" "$DURATION" $pl > "$out/offer-$phase" || :
  while read -r m v; do
    case $m in offered_tps | p*_sent_tps) u=tx/s ;; *) u=1 ;; esac
    sb_emit "${ax}_$phase" "$impl" "$ds" "$m" "$v" "$u"
  done < "$out/offer-$phase"
  while read -r m v; do
    case $m in blocks | txs | cpu_cores) u=1 ;; span_s) u=s ;; tps) u=tx/s ;; mgas_s) u=Mgas/s ;; *_ms) u=ms ;; cpu_us_tx) u=us ;; *) u=B ;; esac
    sb_emit "${ax}_$phase" "$impl" "$ds" "$m" "$v" "$u"
  done < "$out/sum-$phase"
done
# LOAD_AFTER=<command>: run by sh with WL_URL set to the node's RPC, after
# the phases and before the node stops (scripts/verify/workload.sh reads the
# node's chain and the state of the accounts its workload touched)
if [ -n "${LOAD_AFTER:-}" ] && ! node_gone "LOAD_AFTER"; then
  WL_URL=$url sh -c "$LOAD_AFTER" || echo "storage: load $impl $ds: LOAD_AFTER failed" >&2
fi
# LOAD_CHAIN=<file>: the node's chain over its RPC before it stops
# (scripts/engine/xe_chain.sh: <file> and <file>.br), for a full
# validator's import of it (scripts/engine/xe_box.sh verify)
if [ -n "${LOAD_CHAIN:-}" ] && ! node_gone "the chain's read"; then
  bash "$SB_ROOT/scripts/engine/xe_chain.sh" "$url" "$LOAD_CHAIN" > "$LOAD_CHAIN.log" 2>&1 ||
    echo "storage: load $impl $ds: the chain's read failed ($LOAD_CHAIN.log)" >&2
fi
sb_stop; stopped=1; reap
# LOAD_STORE=<file>: the node's block store (its run directory's
# journal.blocks: every committed block) kept before its datadir goes, for a
# full validator's replay of it (scripts/engine/xe_box.sh verify)
if [ -n "${LOAD_STORE:-}" ]; then
  _js=$(find "$dd" -path '*/run/journal.blocks' 2> /dev/null | head -n 1)
  if [ -n "$_js" ]; then cp "$_js" "$LOAD_STORE" || echo "storage: load $impl $ds: copying the block store failed" >&2
  else echo "storage: load $impl $ds: no block store in $dd" >&2; fi
fi
[ $ok = 1 ] || { echo "storage: load $impl $ds not ready (log $log):" >&2; tail -5 "$log" >&2; }
sb_emit $ax "$impl" "$ds" oom "$SB_OOM" bool
_tr=0; [ -z "$TXGEN_SSH" ] || _tr=1
sb_emit $ax "$impl" "$ds" txgen_remote "$_tr" bool
sb_emit $ax "$impl" "$ds" node_exit "$NODE_EXIT" 1
sb_emit $ax "$impl" "$ds" peak_rss_bytes "$SB_PEAK_RSS" B
sb_emit $ax "$impl" "$ds" cgroup_peak_bytes "$SB_CG_PEAK" B
# the cgroup's memory.max (MEM_CAP; "max" when uncapped: null) and its
# memory.events high, max and oom counts (scripts/storage/lib.sh sb_collect)
case $SB_CG_MAX in *[!0-9]*) SB_CG_MAX= ;; esac
sb_emit $ax "$impl" "$ds" cgroup_mem_max_bytes "$SB_CG_MAX" B
sb_emit $ax "$impl" "$ds" cgroup_high_events "$SB_CG_HIGHEV" 1
sb_emit $ax "$impl" "$ds" cgroup_max_events "$SB_CG_MAXEV" 1
sb_emit $ax "$impl" "$ds" cgroup_oom_events "$SB_CG_OOMEV" 1
sb_emit $ax "$impl" "$ds" cpu_ms_life "$SB_CPU_MS" ms
rm -rf "$dd"
