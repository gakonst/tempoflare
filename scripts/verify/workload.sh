#!/bin/bash
# workload.sh: one fixed, seeded, pre-signed TIP-20 transfer workload,
# replayed into any node through scripts/storage/load.sh, and the checks
# that each node included exactly the file's transactions and reached the
# same account state (scripts/verify/workload.py).
#
# The workload is tempo's txgen tip20 preset (tempo/v1.19.0
# contrib/bench/txgen/presets/tip20.yml: TIP-20 transfer of 1 unit of one of
# the bloat dataset's 4 tokens to a random account of the same pool, fee in
# pathUSD, gas limit 300,000, 100 gwei max fee and tip) generated once by
# txgen (tempoxyz/txgen, TXGEN_REF ca43732) with protocol nonces (nonce key
# 0) instead of the preset's expiring ones: an expiring transaction is
# signed with valid_before = generation time + 10 s, so a file of them is
# void seconds later. Senders and recipients: the dataset's signable bloat
# holders [A0, A1) (default [0, 8000); each holds 16,777,215 of every
# token on bloat1gf), so every node starts from the same funded state.
#
#   [EXP=1] bash scripts/verify/workload.sh gen OUT N [SEED]
#                                                      generate N txs into OUT (NDJSON, txgen's
#                                                      generate | bench send format), then
#                                                      OUT.scan/ (meta.json: sha256, count,
#                                                      hash-set sha256; hashes; touched;
#                                                      expected.json), OUT.info and
#                                                      OUT.p<i>.of<PIPES> shards (each sender's
#                                                      transactions in one shard, in order)
#   sudo -E bash scripts/verify/workload.sh run IMPL TAG OUT [VAR=value ...]
#                                                      replay OUT into IMPL (reth; mem: the
#                                                      bundle in BUNDLE, run by
#                                                      scripts/engine/xe_box.sh run, which also
#                                                      verifies its chain; disk3: the bundle in
#                                                      TL_FRONT_DISK3) as a lone validator on DS,
#                                                      from the same imported datadir and genesis
#                                                      as load.sh; before the node stops, its
#                                                      chain (blocks, every tx's receipt) and the
#                                                      state of every touched account go to
#                                                      $SD/results/TAG.wl/
#   bash scripts/verify/workload.sh compare OUT TAG... the same tx hash set as OUT on every
#                                                      chain (missing, extra, failed), the same
#                                                      nonces and token balances on every chain
# env: SD (/data/storage), DS (bloat1gf), A0 (0), A1 (8000), SEED (7), PIPES (4:
# txgen pipelines, as xe_box.sh), TPS (15000: offered; below what Rust tempo
# includes, so no node's pool overflows), TXGEN_TEMPO_BIN ($SD/bin/txgen-tempo),
# SIGNERS (16: generate's signing workers), WL_ADV (1: run
# scripts/verify/adversarial.py's invalid transactions against the node
# before its chain is read; their results in $SD/results/TAG.wl/adversarial.json).
# EXP=1: tempo's tip20 preset unchanged (expiring nonces, the claimed runs'
# workload), generated with --defer-signing: the file holds each
# transaction's fields and signer, and bench send signs it as it sends
# (valid_before = send time + 10 s), so hashes differ between runs and the
# checks key on (sender, nonce key, nonce) instead.
# PRESET=public-mix (tempo's txgen default preset, aliases.json): record runs
# load.sh's own public-mix pipeline once on a fresh node (IMPL, normally reth):
# its faucet funding and fixture setup pass go to the node as usual, and the
# main generate is txgen with --defer-signing, -n N and seed 99 into OUT
# (scripts/verify/replay-txgen WL_RECORD), sent nowhere. A run of such a
# file (OUT.info preset=public-mix) is load.sh's pipeline with one pipeline,
# the cold phase and the file's TPS and DURATION (the setup depends on both:
# zone count and portal funding): funding and setup through the real txgen
# again (the same transactions on a fresh chain; their output kept in
# TAG.wl/setup.ndjson and compared with OUT.setup), then OUT streamed to bench
# send, which signs each transaction as it sends (OUT.txgen/presets/
# public-mix.prepared.yml). The checks key on (sender, nonce key, nonce), as
# a multiset (public-mix's zone and vault templates are expiring with nonce
# 0). Funding: txgen fund asks the node's faucet (tempo_fundAddress), whose
# transactions are expiring and signed by the node at request time; here
# WL_FUND=signed (default) mints the same amounts from the same dev key by
# transactions this harness signs and sends (workload.py fund), the same calls
# on every node, whatever its faucet does (WL_FUND=faucet keeps the node's).
#   [TPS=3000] [DURATION=ceil(N / TPS)] sudo -E bash scripts/verify/workload.sh record IMPL TAG OUT N
# A run replaces load.sh's txgen generate with scripts/verify/replay-txgen,
# which streams shard i of OUT to pipeline i (load.sh moves generate's seed
# by the pipeline's index); load.sh's bench send, drain, LOAD_STORE and
# every other step are unchanged. Needs a box set up for load.sh
# (scripts/engine/xe_box.sh setup), uv and network for eth-account.
set -eu
R=$(cd "$(dirname "$0")/../.." && pwd); cd "$R"
export SD=${SD:-/data/storage} DS=${DS:-bloat1gf}
A0=${A0:-0}; A1=${A1:-8000}; PIPES=${PIPES:-4}
TOKENS=0x20c0000000000000000000000000000000000000,0x20c0000000000000000000000000000000000001,0x20c0000000000000000000000000000000000002,0x20c0000000000000000000000000000000000003
export PATH=$SD/bin:/usr/local/bin:$PATH
py() { uv run -q --no-project --with eth-account==0.13.7 --with 'eth-hash[pycryptodome]' python3 -I "$R/scripts/verify/workload.py" "$@"; }
# info OUT KEY: KEY's value in OUT.info
info() { sed -n "s/^$2=//p" "$1.info" 2> /dev/null | head -n 1; }
# node_load IMPL TAG [VAR=value ...]: one load.sh run of IMPL (run's header)
node_load() {
  _i=$1; _t=$2; shift 2
  case $_i in
  mem) bash scripts/engine/xe_box.sh run "$_t" "${BUNDLE:?run mem: BUNDLE}" "$@" ;;
  reth | disk3)
    i=reth; [ "$_i" = reth ] || i=tempolang@disk3
    [ -n "$(ls -A "$SD/dd/$i-$DS" 2> /dev/null)" ] || GROUP=imp-$_i AXES=import sh scripts/storage/stage100.sh import "$i"
    rm -f "$SD/results/$_t.store"
    env "$@" DS=$DS CPUS=0-7 MEM_CAP=${MEM_CAP:-24G} COLD=1 DURATION=${DURATION:-60} TXGEN_CPUS=8-23,32-47 PROFILE=0 PHASES=cold \
      LOAD_STORE="$SD/results/$_t.store" TXGEN_SEND_ARGS="--max-pending 0" GROUP=$_t sh scripts/storage/stage100.sh load "$i" || echo "workload: load $_t failed" >&2
    ls -t "$SD"/logs/load-${i%%@*}-$DS-*.log | head -1 > "$SD/results/$_t.logname" ;;
  *) echo "workload: IMPL is reth, mem or disk3" >&2; exit 2 ;;
  esac
}
cmd=${1:?usage: workload.sh gen|record|run|compare}; shift
case $cmd in
gen)
  out=${1:?gen OUT N}; n=${2:?gen OUT N}; seed=${3:-${SEED:-7}}
  tx=${TXGEN_TEMPO_BIN:-$SD/bin/txgen-tempo}
  cid=$(jq -r .config.chainId "$SD/$DS/genesis.json")
  abi=$SD/src/tempo/contrib/bench/txgen/tip20.abi.json
  [ -f "$abi" ] || { echo "workload: no $abi (tempo's source: scripts/engine/xe_box.sh setup)" >&2; exit 1; }
  df=
  if [ "${EXP:-0}" = 1 ]; then
    py spec-exp "$out.yml" "$SD/src/tempo/contrib/bench/txgen/presets/tip20.yml" "$cid" "$A0" "$A1" "$TOKENS" "$abi"; df=--defer-signing
  else py spec "$out.yml" "$cid" "$A0" "$A1" "$TOKENS" "$abi"; fi
  t0=$(date +%s)
  "$tx" generate -s "$out.yml" -n "$n" --seed "$seed" --signing-workers "${SIGNERS:-16}" $df -o "$out.tmp"
  mv "$out.tmp" "$out"
  echo "workload: generated $n txs in $(( $(date +%s) - t0 )) s (chain $cid, seed $seed, accounts [$A0, $A1))" >&2
  py scan "$out" "$out.scan" 1000
  # shards: every sender's lane in one pipeline (its nonces in order)
  python3 -I -c '
import json, sys
out, p = sys.argv[1], int(sys.argv[2])
fs = [open("%s.p%d.of%d" % (out, i, p), "w") for i in range(p)]
for l in open(out):
    fs[int(json.loads(l)["sender"], 16) % p].write(l)
' "$out" "$PIPES"
  { echo "seed=$seed"; echo "chain_id=$cid"; echo "accounts=$A0..$A1"; echo "count=$n"
    echo "mode=$([ "${EXP:-0}" = 1 ] && echo expiring-deferred-signing || echo protocol-nonce-presigned)"; echo "txgen_ref=${TXGEN_REF:-ca43732}"; echo "txgen_sha256=$(sha256sum "$tx" | cut -c1-64)"
    echo "file_sha256=$(sha256sum "$out" | cut -c1-64)"; } > "$out.info"
  cat "$out.info" ;;
run)
  impl=${1:?run IMPL TAG OUT}; tag=${2:?run IMPL TAG OUT}; out=$(readlink -f "${3:?run IMPL TAG OUT}"); shift 3
  wd=$SD/results/$tag.wl; rm -rf "$wd"; mkdir -p "$wd"
  export WL_FILE=$out WL_TXGEN=${TXGEN_TEMPO_BIN:-$SD/bin/txgen-tempo}
  if [ "$(info "$out" preset)" = public-mix ]; then
    # a recorded public-mix file (record): one pipeline at its TPS and
    # DURATION, the setup through the real txgen, bench send signing
    PIPES=1; [ -z "${TPS:-}" ] || [ "$TPS" = "$(info "$out" tps)" ] || echo "workload: TPS=$TPS ignored: $out was recorded at $(info "$out" tps)" >&2
    export PRESET=public-mix TPS=$(info "$out" tps) DURATION=$(info "$out" duration) WL_SETUP=pass WL_SETUP_OUT=$wd/setup.ndjson WL_SPEC_OUT=$wd/spec.yml
    # funding by signed mints (WL_FUND=signed, the default here; faucet: the node's tempo_fundAddress)
    export WL_FUND=${WL_FUND:-signed} WL_FUND_OUT=$wd/fund.json WL_R=$R WL_TOKENS=$TOKENS
    export WL_LATE_SPEC=$out.txgen/presets/public-mix.prepared.yml WL_BENCH=${TXGEN_BENCH_BIN:-$SD/bin/bench} TXGEN_BENCH_BIN=$R/scripts/verify/replay-bench WL_FULL=full
    set -- "$@" PRESET=public-mix TXGEN_PIPES=1 PHASES=cold
  else
    [ "$PIPES" = 1 ] || [ -f "$out.p0.of$PIPES" ] || { echo "workload: no shards of $out for PIPES=$PIPES (gen)" >&2; exit 1; }
    # an EXP=1 file (deferred signing): bench send signs as it sends
    if head -n 1 "$out" | grep -q '"late_sign"'; then
      export WL_LATE_SPEC=$out.yml WL_BENCH=${TXGEN_BENCH_BIN:-$SD/bin/bench} TXGEN_BENCH_BIN=$R/scripts/verify/replay-bench WL_FULL=full
    fi
  fi
  export WL_PIPES=$PIPES TXGEN_TEMPO_BIN=$R/scripts/verify/replay-txgen
  # load.sh runs LOAD_AFTER with WL_URL before it stops the node
  export LOAD_AFTER="bash '$R/scripts/verify/workload.sh' dump '$wd' '$out'"
  export TPS=${TPS:-15000} TXGEN_PIPES=$PIPES
  # WL_EARLY=1: chain id 0 transfers from the moment the node's RPC answers
  # (scripts/verify/adversarial.py early), checked with WL_ADV's cases
  if [ "${WL_EARLY:-0}" = 1 ]; then
    uv run -q --no-project --with eth-account==0.13.7 --with 'eth-hash[pycryptodome]' python3 "$R/scripts/verify/adversarial.py" early       "http://127.0.0.1:${PORT:-18545}" "$wd" 20 > "$wd/early.log" 2>&1 &
  fi
  node_load "$impl" "$tag" "$@"
  ls "$wd" ;;
record)
  impl=${1:?record IMPL TAG OUT N}; tag=${2:?record IMPL TAG OUT N}; out=$(readlink -m "${3:?record IMPL TAG OUT N}"); n=${4:?record IMPL TAG OUT N}; shift 4
  [ "${PRESET:-public-mix}" = public-mix ] || { echo "workload: record takes PRESET=public-mix" >&2; exit 2; }
  tps=${TPS:-3000}; dur=${DURATION:-$(( (n + tps - 1) / tps ))}
  mkdir -p "$(dirname "$out")"; rm -f "$out" "$out.setup"
  wd=$SD/results/$tag.wl; rm -rf "$wd"; mkdir -p "$wd"
  tx=${TXGEN_TEMPO_BIN:-$SD/bin/txgen-tempo}
  export WL_RECORD=$out WL_N=$n WL_TXGEN=$tx TXGEN_TEMPO_BIN=$R/scripts/verify/replay-txgen
  export PRESET=public-mix TPS=$tps DURATION=$dur TXGEN_PIPES=1 WL_FULL=full
  export WL_FUND=${WL_FUND:-signed} WL_FUND_OUT=$wd/fund.json WL_R=$R WL_TOKENS=$TOKENS
  # the record node's chain (funding and setup only), for reference
  export LOAD_AFTER="bash '$R/scripts/verify/workload.sh' dump '$wd' '$out'"
  node_load "$impl" "$tag" "$@" PRESET=public-mix TXGEN_PIPES=1 PHASES=cold
  [ -s "$out" ] || { echo "workload: record $tag wrote no $out (load log: $(cat "$SD/results/$tag.logname" 2> /dev/null))" >&2; exit 1; }
  py scan "$out" "$out.scan" 0
  { echo "preset=public-mix"; echo "seed=99"; echo "tps=$tps"; echo "duration=$dur"; echo "count=$n"
    echo "chain_id=$(jq -r .config.chainId "$SD/$DS/genesis.json")"; echo "dataset=$DS"; echo "mode=expiring-deferred-signing"
    echo "recorded_on=$impl"; echo "tempo_version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$SD/src/tempo/Cargo.toml" | head -n 1)"
    echo "txgen_ref=${TXGEN_REF:-ca43732}"; echo "txgen_sha256=$(sha256sum "$tx" | cut -c1-64)"
    echo "bench_sha256=$(sha256sum "${TXGEN_BENCH_BIN:-$SD/bin/bench}" | cut -c1-64)"
    echo "file_sha256=$(sha256sum "$out" | cut -c1-64)"; echo "setup_sha256=$(sha256sum "$out.setup" | cut -c1-64)"
    echo "setup_txs=$(wc -l < "$out.setup")"; echo "spec_sha256=$(sha256sum "$out.txgen/presets/public-mix.prepared.yml" | cut -c1-64)"; } > "$out.info"
  cat "$out.info" ;;
dump)
  # (load.sh's LOAD_AFTER) the chain and the touched accounts' state, from the live node
  wd=$1; out=$2
  # WL_ADV=1: scripts/verify/adversarial.py's cases first, so the chain dump holds them
  if [ "${WL_ADV:-0}" = 1 ]; then
    uv run -q --no-project --with eth-account==0.13.7 --with 'eth-hash[pycryptodome]' python3 "$R/scripts/verify/adversarial.py" "$WL_URL" "$wd"       "$(jq -r .config.chainId "$SD/$DS/genesis.json")" > "$wd/adversarial.log" 2>&1 || echo "workload: adversarial cases failed ($wd/adversarial.log)" >&2
  fi
  py chain "$WL_URL" "$wd" 1 "${WL_FULL:-}" > "$wd/chain.log" 2>&1 || echo "workload: chain dump failed ($wd/chain.log)" >&2
  { cat "$out.scan/touched"; awk '{ print $5 }' "$wd/blocks" 2> /dev/null; echo 0xfeec000000000000000000000000000000000000; } | sort -u | grep '^0x' > "$wd/addrs"
  py state "$WL_URL" "$wd" "$wd/addrs" "$TOKENS" > "$wd/state.log" 2>&1 || echo "workload: state dump failed ($wd/state.log)" >&2
  cat "$wd/chain.log" "$wd/state.log" >&2 ;;
compare)
  out=${1:?compare OUT TAG...}; shift
  d=; for t in "$@"; do d="$d $SD/results/$t.wl"; done
  # shellcheck disable=SC2086
  py compare "$out.scan" $d ;;
*) echo "workload.sh: unknown command $cmd" >&2; exit 2 ;;
esac
