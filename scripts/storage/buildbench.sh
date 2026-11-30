#!/bin/sh
# The disk node's builder's own cost (disk3; written for disk2), without txgen at load time, RPC or intake
# (docs/REAL_STATE.md, "Build bench"): a lone validator on a copy of an
# imported datadir, its mempool fed straight from the node input's
# "M <file>" (scripts/harness/tempo writes that line when the node runs
# without --http), filled at once with COUNT pre-signed TIP-20 transfers.
# The node then builds full blocks until the pool is empty. Its own
# per-block "P" lines (node/val_glue.tl node_propose) give each block's
# transactions, build (b), selection (s) and execution (x) ms, and its
# merge, root and seal us.
#   scripts/storage/buildbench.sh <impl> <dataset>
#   ROUNDS=3 CPUS=0-7 MEM_CAP=24G COLD=1 scripts/storage/buildbench.sh tempolang@disk3 bloat10gf
# The transfers are txgen's tip20 preset (tempo's contrib/bench/txgen
# presets: random senders and recipients among ACCOUNTS_TX of txgen's
# mnemonic, which generate-state-bloat funds, 4 tokens, fee token pathUSD),
# from txgen-tempo generate with a fixed SEED, so every round and every
# build gets the same transfers:
#   NONCE=expiring  txgen's load (TIP-1106 expiring nonces, as load.sh runs
#                   it), valid for at most 30 s: signed chunk by chunk as
#                   they are fed (below).
#   NONCE=protocol  sequential nonces (the default): a fixed set, signed
#                   once per dataset and reused by every round.
# The feed: chunks of CHUNK (20000) transfers, each written when the node
# has included all but BACKLOG (40000) of those fed (the node's P lines), so
# expiring ones are signed just before they are fed (each chunk its own
# txgen seed) and none expire waiting, and both kinds keep the same pool
# depth. FEED picks where they go:
#   FEED=file  the node input's mempool file (the default): no RPC, no intake
#   FEED=rpc   the node's HTTP RPC (its argv keeps --http, port 18545), sent
#              by txgen's bench send (TXGEN_BENCH_BIN) at TPS (50000, as
#              load.sh offers), so the front's RPC intake runs while the
#              builder builds, as under load.sh
# Per round, from the blocks of at least MIN_TXS transactions (the full
# ones): their count, the median transactions, b, s, x, merge, root and
# seal, execution and build us per transaction, and how many of COUNT were
# included (expired or refused ones are not). Each value is emitted as axis
# "build" (scripts/storage/lib.sh's JSON lines, to $SB_OUT when set) and a
# RESULT line. The datadir copy is deleted after the round.
# WARM more transfers go first in the same feed (the same signed sequence,
# so protocol nonces stay contiguous); the blocks holding them are not
# measured.
# WORKLOAD=cold: recipients drawn uniformly from the dump's unsignable bloat
# holders, as load.sh's WORKLOAD=cold (scripts/storage/holders.py), metrics
# under axis coldbuild; ACCOUNTS_TX senders at most the dataset's SIGNABLE.
# Env: COUNT (80000), WARM (40000; WARM + COUNT at most 130,000: the
#   mempool holds 131,072), NONCE (protocol), FEED (file), CHUNK, BACKLOG,
#   TPS, SEED (1),
#   ACCOUNTS_TX (1000), MIN_TXS (1000), ROUNDS (1), TIMEOUT (300 s a round),
#   EMPTY_BLOCKS (5), TL_SPEC (0: no speculative child builds), TXGEN_TEMPO_BIN, TXGEN_WORKERS (8), TXGEN_CPUS, and
#   the method's CPUS, MEM_CAP, COLD, SB_CG_ROOT; the reference's source at
#   $SD/src/tempo (its txgen presets and bench-e2e.nu).
# BUDGET (auto): after the last round, scripts/engine/budget.py checks every
#   round's node log against the serial stages' ratchets (the @budget
#   attributes on node/pipe.tl's stage functions, read from the bundle's
#   syms, TL_FRONT.syms from scripts/harness/pack.sh, else this checkout's src-tl;
#   docs/engine/budgets.md) and the run fails when a stage's median us per
#   transaction is over its ratchet. auto: when the logs are the pipelined
#   node's (PP lines); 1: always (no pipelined log fails); 0: never.
set -eu
. "$(dirname "$0")/lib.sh"; . "$(dirname "$0")/impl.sh"
impl=$1; ds=$2
case $impl in tempolang*) ;; *) sb_die "buildbench: tempolang only" ;; esac
label=; case $impl in *@*) label=${impl#*@} ;; esac
if [ -n "$label" ]; then L=$(echo "$label" | tr 'a-z-' 'A-Z_'); eval "TL_FRONT=\${TL_FRONT_$L:-\${TL_FRONT:-}}"; export TL_FRONT; fi
SB_LABEL=$impl; export SB_LABEL
# txgen.nu node-args (lib.sh SB_NU_MIN): nu from $SD/bin first (setup.sh bin)
PATH=$SD/bin:$PATH; export PATH
sb_nu_ok || sb_die "buildbench: txgen.nu needs nu >= $SB_NU_MIN, found $(nu --version 2> /dev/null || echo none) (scripts/storage/setup.sh bin installs it into $SD/bin)"
bin=$(impl_bin tempolang); src=$(impl_datadir tempolang "$ds")
[ -n "$bin" ] && [ -d "$src" ] || sb_die "buildbench: no bundle (TL_FRONT_<LABEL>) or no datadir $src (import it first)"
COUNT=${COUNT:-80000}; WARM=${WARM:-40000}; NONCE=${NONCE:-protocol}; SEED=${SEED:-1}; ACC=${ACCOUNTS_TX:-1000}
MIN_TXS=${MIN_TXS:-1000}; ROUNDS=${ROUNDS:-1}; TIMEOUT=${TIMEOUT:-300}
case $NONCE in expiring|protocol) ;; *) sb_die "buildbench: NONCE is expiring or protocol" ;; esac
FEED=${FEED:-file}; CHUNK=${CHUNK:-20000}; BACKLOG=${BACKLOG:-40000}; TPS=${TPS:-50000}
case $FEED in file) ;; rpc) [ -x "${TXGEN_BENCH_BIN:-}" ] || sb_die "buildbench: FEED=rpc needs TXGEN_BENCH_BIN" ;; *) sb_die "buildbench: FEED is file or rpc" ;; esac
[ -x "${TXGEN_TEMPO_BIN:-}" ] || sb_die "buildbench: no TXGEN_TEMPO_BIN"
BUDGET=${BUDGET:-auto}
case $BUDGET in 0|1|auto) ;; *) sb_die "buildbench: BUDGET is 0, 1 or auto" ;; esac
SB_IMPL_VERSION=$(sb_impl_version tempolang "$bin")
# No speculative builds (the front's TL_SPEC, the node input's "P 0"): with
# the whole pool present the validator builds most blocks in a forked child
# (P lines' pre=1), a path txgen's loads never take (pre=0 in every load
# block), whose copy-on-write faults make it ~3x slower per transaction.
export TL_SPEC=${TL_SPEC:-0}
mkdir -p "$SD/logs" "$SD/buildbench"
nd=$(impl_lone_devnet "$ds" "$SD/logs/buildbench-$ds")
chain=$(jq -r .config.chainId "$nd/genesis.json")
P=$SD/src/tempo/contrib/bench/txgen/presets/tip20
[ -d "$P" ] || sb_die "buildbench: no txgen presets at $P (scripts/storage/setup.sh bin)"
WORKLOAD=${WORKLOAD:-hot}; ax=build; wl=
case $WORKLOAD in
hot) ;;
cold)
  ax=coldbuild; wl=-cold
  sb_counts "$SD/$ds"; sg=${SIGNABLE:-10000}
  [ "$ACC" -le "$sg" ] || sb_die "buildbench: WORKLOAD=cold: ACCOUNTS_TX=$ACC over the dump's $sg signable holders"
  [ -f "$SD/$ds/state_bloat.bin" ] || sb_die "buildbench: WORKLOAD=cold needs the dataset's dump ($SD/$ds/state_bloat.bin)"
  hv=$(python3 -I "$SB_ROOT/scripts/storage/holders.py" "$SD/$ds/state_bloat.bin" "$sg") || sb_die "buildbench: no holders in $SD/$ds/state_bloat.bin"
  eval "$hv" ;;
*) sb_die "buildbench: WORKLOAD is hot or cold" ;;
esac
spec=$SD/buildbench/spec-$NONCE-$chain$wl.yml
{
  echo "include:"
  for f in base recipient-users fee-token-pathusd auth-direct nonce-$NONCE; do echo "  - $P/$f.yml"; done
  echo "merge:"; echo "  chain_id: $chain"
  if [ -n "$wl" ]; then
    printf '  address_pools:\n    bloat_holders:\n      fast:\n        seed: "test test test test test test test test test test test junk"\n        range:\n          - %s\n          - %s\n' "$sg" "$HOLDERS"
  fi
  if [ "$NONCE" = expiring ] || [ -n "$wl" ]; then printf '  templates:\n    tip20_transfer:\n'; fi
  if [ "$NONCE" = expiring ]; then printf '      valid_for_secs: 30\n'; fi
  if [ -n "$wl" ]; then printf '      call:\n        args:\n          - address_pool:\n              pool: bloat_holders\n              select: random\n          - 1\n'; fi
} > "$spec"
export TXGEN_ACCOUNTS=$ACC
TXGEN_TIP20_TOKENS='["0x20c0000000000000000000000000000000000000","0x20c0000000000000000000000000000000000001","0x20c0000000000000000000000000000000000002","0x20c0000000000000000000000000000000000003"]'
export TXGEN_TIP20_TOKENS
gen() { # gen OUT N SEED: N signed transfers, txgen's records in OUT.ndjson, one 0x-hex line each in OUT
  ${TXGEN_CPUS:+taskset -c $TXGEN_CPUS} "$TXGEN_TEMPO_BIN" generate --spec "$spec" --count "$2" --seed "$3" \
    --signing-workers "${TXGEN_WORKERS:-8}" -o "$1.json" > "$1.gen" 2>&1 || { tail -3 "$1.gen" >&2; sb_die "buildbench: txgen generate failed"; }
  jq -c 'select(.phase == "workload")' "$1.json" > "$1.ndjson"; rm -f "$1.json"
  jq -r .raw "$1.ndjson" > "$1"
  [ "$(wc -l < "$1")" = "$2" ] || sb_die "buildbench: txgen wrote $(wc -l < "$1") of $2"
}
[ $((WARM + COUNT)) -le 130000 ] || sb_die "buildbench: WARM + COUNT over the mempool's 131,072"
fixed=$SD/buildbench/tx-protocol-$chain-$ACC-$SEED-$((WARM + COUNT))$wl
if [ "$NONCE" = protocol ] && [ ! -s "$fixed.ndjson" ]; then gen "$fixed" $((WARM + COUNT)) "$SEED"; fi
# the node cgroup's CPU us so far (empty without one)
cgu() { [ -n "$SB_CG" ] && awk '$1 == "usage_usec" { print $2 }' "$SB_CG/cpu.stat" 2> /dev/null || echo; }
# included <p0>: the transactions in the P lines after p0
included() { grep '^P ' "$log" | tail -n +"$(($1 + 1))" | awk '{ for (i = 4; i <= NF; i++) if ($i ~ /^t=/) s += substr($i, 3) } END { print s + 0 }'; }
# feed <p0>: WARM + COUNT transfers in CHUNKs to fd 3, each once fewer
# than BACKLOG fed are not yet included (or TIMEOUT s without a block
# taking any)
feed() {
  _tot=$((WARM + COUNT)); _fed=0; _k=0; _inc=0; _at=$(sb_now_ms)
  while [ $_fed -lt $_tot ]; do
    kill -0 "$SB_PID" 2> /dev/null || sb_die "buildbench: the node exited ($log)"
    [ -z "$sp" ] || kill -0 "$sp" 2> /dev/null || sb_die "buildbench: bench send exited ($out/send.log)"
    _i=$(included "$1"); [ "$_i" = "$_inc" ] || { _inc=$_i; _at=$(sb_now_ms); }
    [ $(( $(sb_now_ms) - _at )) -lt $((TIMEOUT * 1000)) ] || { echo "buildbench: nothing included in $TIMEOUT s; fed $_fed" >&2; return 1; }
    if [ $((_fed - _inc)) -ge "$BACKLOG" ]; then sleep 0.05; continue; fi
    _n=$CHUNK; [ $((_fed + _n)) -le $_tot ] || _n=$((_tot - _fed))
    if [ "$NONCE" = expiring ]; then gen "$out/chunk" $_n $((SEED * 100000 + _k))
    else sed -n "$((_fed + 1)),$((_fed + _n))p" "$fixed" > "$out/chunk"; sed -n "$((_fed + 1)),$((_fed + _n))p" "$fixed.ndjson" > "$out/chunk.ndjson"; fi
    if [ "$FEED" = rpc ]; then cat "$out/chunk.ndjson" >&3; else cat "$out/chunk" >&3; fi
    _fed=$((_fed + _n)); _k=$((_k + 1))
  done
}
# until EMPTY_BLOCKS blocks in a row carry nothing after the first full one
# past P line p0 of $log (or TIMEOUT)
drained() { # p0
  _end=$(( $(sb_now_ms) + TIMEOUT * 1000 ))
  while kill -0 "$SB_PID" 2> /dev/null && [ "$(sb_now_ms)" -lt $_end ]; do
    sb_sample > /dev/null
    grep '^P ' "$log" | tail -n +"$(($1 + 1))" | awk -v e="${EMPTY_BLOCKS:-5}" '
      { t = 0; for (i = 4; i <= NF; i++) if ($i ~ /^t=/) t = substr($i, 3) + 0 }
      t > 0 { seen = 1; z = 0; next } seen { z++ } END { exit !(seen && z >= e) }' && return 0
    sleep 0.5
  done
  return 1
}
# the node's argv: bench-e2e.nu's (txgen.nu node-args), without the RPC
# unless FEED=rpc
tnu() { (cd "$SD/src/tempo" && nu -I "$SD/src/tempo" "$SB_ROOT/scripts/storage/txgen.nu" "$@"); }
r=0; logs=
while [ $r -lt "$ROUNDS" ]; do
  r=$((r + 1))
  log=$SD/logs/buildbench-$impl-$ds-$(date +%s).log; out=$log.d; mkdir -p "$out"
  dd=$SD/dd/buildbench-$impl-$ds
  rm -rf "$dd"; cp -a "$src" "$dd"
  "$bin" regenesis --chain "$nd/genesis.json" --datadir "$dd" --sync-validator-config-v2 > "$log.regenesis" 2>&1 ||
    sb_die "buildbench: regenesis failed ($log.regenesis)"
  tnu node-args --tempo-bin "$bin" --genesis "$nd/genesis.json" --datadir "$dd" --log-dir "$out/node" \
    --keys "$nd/127.0.0.1:8000" --http-port 18545 > "$out/argv.raw" 2> "$out/argv.removed"
  awk 'f; /^ARGV$/ { f = 1 }' "$out/argv.raw" | awk -v keep="$([ "$FEED" = rpc ] && echo 1)" '
    keep { print; next }
    /^--(http|ws)$/ { next }
    /^--(http|ws)\./ { skip = 1; next }
    skip { skip = 0; next }
    { print }' > "$out/argv"
  set --; while IFS= read -r a || [ -n "$a" ]; do set -- "$@" "$a"; done < "$out/argv"
  SB_DIR=$dd sb_start "$log" "$bin" "$@"
  stopped=0
  sp=
  trap '[ -z "$sp" ] || kill "$sp" 2> /dev/null; [ $stopped = 1 ] || sb_stop; for _p in "$dd" "$nd/127.0.0.1:8000"; do pkill -9 -f -- "$_p" 2> /dev/null || :; done; rm -rf "$dd"' EXIT
  # ready: the node finalized its second block
  end=$(( $(sb_now_ms) + 600000 ))
  while ! grep -q '^F 2 ' "$log" 2> /dev/null; do
    kill -0 "$SB_PID" 2> /dev/null && [ "$(sb_now_ms)" -lt $end ] || { tail -5 "$log" >&2; sb_die "buildbench: the node did not start ($log)"; }
    sleep 0.2
  done
  if [ "$FEED" = rpc ]; then
    # bench send reads the chunks from a FIFO held open for the round
    mp=$out/feed; rm -f "$mp"; mkfifo "$mp"
    ${TXGEN_CPUS:+taskset -c $TXGEN_CPUS} "$TXGEN_BENCH_BIN" send --rpc-url http://127.0.0.1:18545 --tps "$TPS" \
      --max-concurrent 500 --retries 0 --skip-setup < "$mp" > "$out/send.log" 2>&1 &
    sp=$!; exec 3> "$mp"
  else
    mp=$(dirname "$(sed -n 's/.*node input \([^ ]*\) .*/\1/p' "$log" | head -n 1)")/mempool
    [ -f "$mp" ] || sb_die "buildbench: no mempool file $mp (the node must run without --http)"
    exec 3>> "$mp"
  fi
  # the blocks that include the first WARM are the warm-up (records loaded,
  # and the builder's selection cap, propose.tl pr_selcap, which starts low
  # on an idle node and grows each full block, reaching its steady size),
  # the rest are measured
  p0=$(grep -c '^P ' "$log" || :)
  t0=$(sb_now_ms); rb0=$(sb_cg_io rbytes); cu0=$(cgu)
  feed "$p0" || :
  drained "$p0" || echo "buildbench: the pool did not drain in $TIMEOUT s" >&2
  wall=$(( $(sb_now_ms) - t0 )); rb1=$(sb_cg_io rbytes); cu1=$(cgu); ia=$(included "$p0")
  exec 3>&-
  if [ -n "$sp" ]; then kill "$sp" 2> /dev/null || :; wait "$sp" 2> /dev/null || :; sp=; fi
  sb_stop; stopped=1
  for _p in "$dd" "$nd/127.0.0.1:8000"; do pkill -9 -f -- "$_p" 2> /dev/null || :; done
  rm -rf "$dd"; trap - EXIT
  grep '^P ' "$log" | tail -n +"$((p0 + 1))" > "$out/blocks"
  awk -v min="$MIN_TXS" -v count="$COUNT" -v warm="$WARM" -v wall="$wall" '
    function med(a, n,   i, j, t) { for (i = 2; i <= n; i++) { t = a[i]; for (j = i - 1; j >= 1 && a[j] > t; j--) a[j + 1] = a[j]; a[j + 1] = t }
      return n ? (n % 2 ? a[(n + 1) / 2] : (a[n / 2] + a[n / 2 + 1]) / 2) : "" }
    { delete v; for (i = 4; i <= NF; i++) { k = $i; sub(/=.*/, "", k); x = $i; sub(/^[^=]*=/, "", x); v[k] = x + 0 }
      inc += v["t"]
      if (inc - v["t"] < warm) { winc = inc; next }   # a warm-up block
      if (v["t"] < min) next
      n++; T[n] = v["t"]; B[n] = v["b"]; S[n] = v["s"]; X[n] = v["x"]
      M[n] = v["merge_us"] / 1000; R[n] = v["root_us"] / 1000; E[n] = v["seal_us"] / 1000
      XU[n] = v["x"] * 1000 / v["t"]; BU[n] = v["b"] * 1000 / v["t"]; C[n] = v["c"] }
    END {
      printf "full_blocks %d\nincluded %d\nfed %d\nwall_ms %d\n", n, inc - winc, count, wall
      if (!n) exit
      printf "txs_p50 %s\nbuild_ms_p50 %s\nselect_ms_p50 %s\nexec_ms_p50 %s\nmerge_ms_p50 %s\nroot_ms_p50 %s\nseal_ms_p50 %s\n", med(T, n), med(B, n), med(S, n), med(X, n), med(M, n), med(R, n), med(E, n)
      printf "exec_us_per_tx_p50 %.1f\nbuild_us_per_tx_p50 %.1f\nselcap_p50 %s\n", med(XU, n), med(BU, n), med(C, n) }' "$out/blocks" > "$out/sum"
  # over the whole feed (warm-up included), per included transaction: the
  # bytes the node's cgroup read from disk and the CPU its processes used
  [ "$ia" -gt 0 ] && [ -n "$rb1" ] && { echo "read_b_per_tx $(( (rb1 - rb0) / ia ))"; echo "node_cpu_us_per_tx $(( (cu1 - cu0) / ia ))"; } >> "$out/sum" || :
  while read -r m v; do
    case $m in *_ms*|wall_ms) u=ms ;; *_us_*) u=us ;; read_b_*) u=B ;; *) u=1 ;; esac
    sb_emit $ax "$impl" "$ds" "$m" "$v" "$u"
  done < "$out/sum"
  sb_emit $ax "$impl" "$ds" nonce_expiring "$([ "$NONCE" = expiring ] && echo 1 || echo 0)" bool
  sb_emit $ax "$impl" "$ds" feed_rpc "$([ "$FEED" = rpc ] && echo 1 || echo 0)" bool
  sb_emit $ax "$impl" "$ds" cpu_ms "$SB_CPU_MS" ms
  sb_emit $ax "$impl" "$ds" oom "$SB_OOM" bool
  echo "RESULT buildbench round=$r impl=$impl ds=$ds nonce=$NONCE feed=$FEED $(tr '\n' ' ' < "$out/sum")log=$log"
  logs="$logs $log"
done
if [ "$BUDGET" = 1 ] || { [ "$BUDGET" = auto ] && grep -q '^PP ' $logs; }; then
  bf=$SD/logs/budget-$impl-$ds-$(date +%s).txt
  # the budgets of the binary that ran (its bundle's syms, pack.sh) when
  # there, else this checkout's src-tl
  sy=; [ ! -f "$bin.syms" ] || sy="--syms $bin.syms"
  bs=0; python3 -I "$SB_ROOT/scripts/engine/budget.py" $sy $logs > "$bf" 2>&1 || bs=$?
  cat "$bf"
  sb_emit $ax "$impl" "$ds" budget_ok "$([ $bs = 0 ] && echo 1 || echo 0)" bool
  [ $bs = 0 ] || sb_die "buildbench: the serial stages' budget check failed ($bf)"
fi
