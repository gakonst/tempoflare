#!/bin/sh
# xe's node-level differential check (scripts/test.sh GROUP=xe, "xe_node"):
# the same signed blocks built by the offline builder (scripts/node-build/
# bench.sh) in each mode of XE_MODES and imported, every block executed and
# its state root and receipts checked, by the full-state validator running
# the current node's exec (bench.sh CHECK=1: "RESULT check all_ok=1"). A
# block whose state root, receipts root or any written slot differs from the
# reference's fails the import, so all_ok=1 means identical roots for every
# block.
# With xe's builder path (src-tl/xe/xe_nb.tl: the kernel runs the admitted
# transactions inside the build, TL_XE; bench.sh XE=n), the xe mode runs
# twice: TL_XE=1
# (the kernel's results used; the builder's RESULT line must show xe_tx > 0,
# transactions the kernel ran) and TL_XE=2 (shadow: every admitted
# transaction run by the kernel and by exec and compared, xe_sh_ok > 0; the
# builder exits 70 on the first difference). With xe's block pipeline
# (src-tl/xe/xe_pipe.tl) it also runs node mode against the full node
# (below, nodemode).
#   XE_MODES   builder STATE_FILES modes (default: xe when sources.sh
#              builds it, else nothing: the check skips)
#   XE_NODE_SELF=1  also the harness's self-test, builder full (~9 min on a
#              Hand, mostly the two builds)
#   ACCOUNTS, PER, FEED, VALID, TXG, BLOCKS: bench.sh's (defaults 2000, 4,
#              1500, 25 (an expiring nonce is valid at most 300 s ahead), 1
#              (txgen's tip20 shape), 3); every mode must include transactions
set -u
cd "$(dirname "$0")/../.."
modes=${XE_MODES:-}
if [ -z "$modes" ] && grep -q 'STATE_FILES:-}" = xe' src-tl/node/sources.sh; then modes=xe; fi
[ "${XE_NODE_SELF:-0}" = 1 ] && modes="full $modes"
if [ -z "$modes" ]; then echo "xe_node: skip (no STATE_FILES=xe build yet; XE_NODE_SELF=1 runs the self-test)"; exit 0; fi
T=${TMPDIR:-/tmp}/xe_node.$$
mkdir -p "$T"; [ -n "${XE_NODE_KEEP:-}" ] || trap 'rm -rf "$T"' EXIT INT TERM
fail=0; out=
# one run: builder STATE_FILES=$1 with TL_XE=$2 (empty: unset), label $3
run() {
  # XE=n: bench.sh's own xe builder (nb-xe, built with STATE_FILES=xe, run
  # with TL_XE=n; the checking validator never sees TL_XE). STATE_FILES alone
  # would share the full builder's cached binary name.
  if env STATE_FILES=$1 ${2:+XE=$2} ACCOUNTS=${ACCOUNTS:-2000} PER=${PER:-4} FEED=${FEED:-1500} VALID=${VALID:-25} TXG=${TXG:-1} BLOCKS=${BLOCKS:-3} CHECK=1 \
      W=${W:-$HOME/.cache/tl-build-bench} sh scripts/node-build/bench.sh > "$T/$3.log" 2>&1 &&
     grep -q '^RESULT check all_ok=1' "$T/$3.log"; then
    nt=$(sed -n 's/^RESULT blocks=[0-9]* txs=\([0-9]*\).*/\1/p' "$T/$3.log" | head -n 1)
    if [ "${nt:-0}" = 0 ]; then
      echo "xe_node FAIL $3: the builder included no transaction (txs=${nt:-missing})"; fail=1; return
    fi
    xt=$(sed -n 's/^RESULT blocks=.* xe_tx=\([0-9]*\).*/\1/p' "$T/$3.log" | head -n 1)
    if [ -n "$2" ] && [ "${xt:-0}" = 0 ]; then
      echo "xe_node FAIL $3: the kernel ran no transaction (xe_tx=${xt:-missing})"; fail=1; return
    fi
    if [ "$2" = 2 ] && ! grep -q '^RESULT blocks=.* xe_sh_ok=[1-9]' "$T/$3.log"; then
      echo "xe_node FAIL $3: no shadowed transaction (xe_sh_ok)"; fail=1; return
    fi
    out="$out $3:$(sed -n 's/^RESULT check all_ok=1 blocks=\([0-9]*\).*/all_ok=1,blocks=\1/p' "$T/$3.log"),txs=$nt${xt:+,xe_tx=$xt}"
  else
    echo "xe_node FAIL $3 (builder STATE_FILES=$1${2:+ TL_XE=$2}):"; tail -n 8 "$T/$3.log"; fail=1
  fi
}
# Node mode (src-tl/xe/xe_pipe.tl: the validator's own proposals through
# xe's dataflow, bench.sh XE_PIPE=1) with the kernel on (TL_XE=1, and the
# shadow TL_XE=2), against the default full node on the same input, with
# deterministic timestamps and a per-block cap so both select in arrival
# order: the chains (B and R lines; a block hash covers its state root,
# receipts root, transactions root and bloom, so every written slot and
# receipt) must be byte for byte the same, the xe chain must be imported by
# the full validator, and the kernel must run the transactions (xe_tx > 0);
# with the kernel on, the proposals may take at most XE_PERF_MAX (2) times
# the same pipeline's with the kernel off (the perf canary). TL_XE=3 (the pipeline's hot
# segment on the kernel over the slab refs, src-tl/xe/xe_x3.tl) runs node
# mode and the T15 schedule the same way, x3_hot > 0, canary included.
# the transactions the kernel ran: TL_XE=3 (the slab path, xe_x3.tl) counts
# its hot segment as x3_hot, the other modes xe_tx
xe_ran() { # xe_ran <TL_XE> <log>
  k=xe_tx; [ "$1" = 3 ] && k=x3_hot
  sed -n "s/^RESULT blocks=.* $k=\([0-9]*\).*/\1/p" "$2" | head -n 1
}
NP='ACCOUNTS=800 PER=2 FEED=0 RCW=0 BMS=500 NB_MAXTX=150 SIGNERS=4 TXG=1 VALID=25'
nodemode() { # nodemode <TL_XE> <label>
  w=${W:-$HOME/.cache/tl-build-bench}
  # shellcheck disable=SC2086
  rm -f "$w/chain.raw"
  if env $NP W="$w" CHECK=1 XE_PIPE=1 XE=$1 VERBOSE=1 sh scripts/node-build/bench.sh > "$T/$2.log" 2>&1 &&
     grep -q '^RESULT check all_ok=1' "$T/$2.log"; then
    grep '^[BR] ' "$w/chain.raw" > "$T/$2.chain"
  else
    echo "xe_node FAIL $2 (node mode, TL_XE=$1):"; tail -n 8 "$T/$2.log"; fail=1; return
  fi
  xt=$(xe_ran "$1" "$T/$2.log")
  if [ "${xt:-0}" = 0 ]; then echo "xe_node FAIL $2: the kernel ran no transaction (xe_tx=${xt:-missing})"; fail=1; return; fi
  if [ ! -f "$T/node_full.chain" ]; then
    # shellcheck disable=SC2086
    # CHECK=1: bench.sh prints the chain (chain.raw) only in its check mode
    rm -f "$w/chain.raw"
    env $NP W="$w" CHECK=1 VERBOSE=1 sh scripts/node-build/bench.sh > "$T/node_full.log" 2>&1 &&
      grep -q '^RESULT check all_ok=1' "$T/node_full.log" || { echo "xe_node FAIL node_full:"; tail -n 8 "$T/node_full.log"; fail=1; return; }
    grep '^[BR] ' "$w/chain.raw" > "$T/node_full.chain"
  fi
  nb=$(grep -c '^B ' "$T/node_full.chain" || :)
  # the perf canary (TL_XE=1 and 3): the proposals' time (nb lines'
  # prop_us: selection, execution, roots, seal) over blocks 2.. (block 1
  # warms the tables) at most XE_PERF_MAX (default 2) x the same pipeline's
  # with the kernel off (XE_PIPE=1, TL_XE unset): like for like, since the
  # pipeline and the default node differ outside xe (sender hints, the
  # roots), which the kernel's cost must not hide behind or be blamed for
  pr=
  if [ "$1" = 1 ] || [ "$1" = 3 ]; then
    if [ ! -f "$T/node_pipe.log" ]; then
      # shellcheck disable=SC2086
      env $NP W="$w" XE_PIPE=1 VERBOSE=1 sh scripts/node-build/bench.sh > "$T/node_pipe.log" 2>&1 || { echo "xe_node FAIL node_pipe (XE_PIPE=1, kernel off):"; tail -n 8 "$T/node_pipe.log"; fail=1; return; }
    fi
    pr=$(awk -v m="${XE_PERF_MAX:-2}" 'FNR == 1 { f++ } /^nb .*blk=/ { b = 0; p = 0; for (i = 1; i <= NF; i++) { if ($i ~ /^blk=/) b = substr($i, 5) + 0; if ($i ~ /^prop_us=/) p = substr($i, 9) + 0 } if (b >= 2) s[f] += p } END { if (s[1] == 0 || s[2] == 0) { print "none"; exit } r = s[2] / s[1]; printf "%.2f%s\n", r, (r > m ? " over" : "") }' "$T/node_pipe.log" "$T/$2.log")
    case $pr in none|*over*) echo "xe_node FAIL $2: perf canary: proposals with the kernel / without = $pr (at most ${XE_PERF_MAX:-2})"; fail=1; return ;; esac
  fi
  if [ "$nb" -gt 2 ] && cmp -s "$T/node_full.chain" "$T/$2.chain"; then
    out="$out $2:chain_same,blocks=$nb,all_ok=1,xe_tx=$xt${pr:+,time_vs_off=$pr}"
  else
    echo "xe_node FAIL $2: the chain differs from the full node's ($nb blocks; $(cmp "$T/node_full.chain" "$T/$2.chain" 2>&1 | head -n 1))"; fail=1
  fi
}
# load.sh's fork schedule (scripts/storage: every fork through T15 at time
# 0; the default genesis leaves T14 and T15 unset): node mode with the
# kernel on and shadowed against the full node, chains byte for byte and
# xe_tx > 0, so xe cannot fall back silently on the forks the bench runs.
# The full validator imports the xe chain on this schedule too, every root
# checked (its input loop applies the genesis's fork schedule since
# ba7b200d).
t15mode() { # t15mode <TL_XE> <label>
  w=${W:-$HOME/.cache/tl-build-bench}
  g=$T/genesis_t15.json
  [ -f "$g" ] || gzip -dc tests/node/val_full/genesis.json.gz |
    jq '.config |= with_entries(if (.key | test("^t[0-9a-z]+Time$")) and .value == null then .value = 0 else . end)' > "$g"
  rm -f "$w/chain.raw"
  # shellcheck disable=SC2086
  env $NP GENESIS="$g" W="$w" CHECK=1 XE_PIPE=1 XE=$1 sh scripts/node-build/bench.sh > "$T/$2.log" 2>&1
  if [ ! -s "$w/chain.raw" ] || ! grep -q '^RESULT check all_ok=1' "$T/$2.log"; then
    echo "xe_node FAIL $2 (T15 schedule, TL_XE=$1): no chain, or the full validator refused it"; tail -n 8 "$T/$2.log"; fail=1; return
  fi
  grep '^[BR] ' "$w/chain.raw" > "$T/$2.chain"
  xt=$(xe_ran "$1" "$T/$2.log")
  if [ "${xt:-0}" = 0 ]; then echo "xe_node FAIL $2: the kernel ran no transaction on the T15 schedule (xe_tx=${xt:-missing})"; fail=1; return; fi
  if [ ! -f "$T/t15_full.chain" ]; then
    rm -f "$w/chain.raw"
    # shellcheck disable=SC2086
    env $NP GENESIS="$g" W="$w" CHECK=1 sh scripts/node-build/bench.sh > "$T/t15_full.log" 2>&1
    [ -s "$w/chain.raw" ] || { echo "xe_node FAIL t15_full: no chain"; tail -n 8 "$T/t15_full.log"; fail=1; return; }
    grep '^[BR] ' "$w/chain.raw" > "$T/t15_full.chain"
  fi
  nb=$(grep -c '^B ' "$T/t15_full.chain" || :)
  if [ "$nb" -gt 2 ] && cmp -s "$T/t15_full.chain" "$T/$2.chain"; then
    out="$out $2:chain_same,blocks=$nb,all_ok=1,xe_tx=$xt"
  else
    echo "xe_node FAIL $2: the T15 chain differs from the full node's ($nb blocks; $(cmp "$T/t15_full.chain" "$T/$2.chain" 2>&1 | head -n 1))"; fail=1
  fi
}
for m in $modes; do
  if [ "$m" = xe ] && [ -f src-tl/xe/xe_nb.tl ]; then
    run xe 1 xe
    run xe 2 xe_shadow
    if [ -f src-tl/xe/xe_pipe.tl ]; then
      nodemode 1 xe_nodemode
      nodemode 2 xe_nodemode_shadow
      t15mode 1 xe_t15
      t15mode 2 xe_t15_shadow
      if [ -f src-tl/xe/xe_x3.tl ]; then
        nodemode 3 xe_nodemode_x3
        t15mode 3 xe_t15_x3
      fi
    fi
  else
    run "$m" "" "$m"
  fi
done
echo "xe_node:$out"
exit $fail
