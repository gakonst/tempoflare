#!/bin/sh
# xe's block pipeline v0 (src-tl/xe/xe_pipe.tl, docs/engine/xe_intake.md
# section 2.2) on the in-memory node, against the node's own propose. The
# offline builder (scripts/node-build/bench.sh, drivers/node_build.tl) with
# deterministic timestamps (each block BMS after the last), no recovery
# workers and a per-block cap of executed transactions (NB_MAXTX: the rest
# cut, left for the next blocks), built as the default node
# (node/propose.tl vt_node_propose) and with XE_PIPE=1 (STATE_FILES=xe, proposals
# through xe's pipeline: the v0 feed from the mempool, the ready queue, the
# execution seam, the seal from the kept raw bytes, finalization by refs:
# drivers/node_build_xe.tl): where the default node's selection is the
# arrival order (each sender's transactions arrive in nonce order), both
# chains (the B and R lines: each block's digest and bytes) must be the
# same byte for byte, and every xe chain is imported by the default
# full-state validator as a follower, every block executed and its state,
# receipts and transactions roots and its hash checked ("RESULT check
# all_ok=1"). Scenarios:
#  - plain: 600 accounts x 3 EIP-1559 transfers, 150 a block, all in the
#    mempool before the first block (FEED=0);
#  - feed: the same with 400 arrivals before each block (FEED=400), so the
#    v0 feed takes the mempool's arrivals block by block;
#  - txg: txgen's tip20 shape (TXG=1: 0x76 transfers on expiring nonces,
#    the fee token pathUSD), 800 accounts x 2;
#  - decoy (NB_DECOY=3: before every third block a proposal on the same
#    parent in another view, never finalized): the decoy's refs go back to
#    the queue (xe_fin_poll: on no path to the next parent), so the real
#    proposal takes the same transactions and every transfer lands;
#  - extra (NB_EXTRA=3: every third block carries 300 bytes of header
#    extra data, as a dealer log): the header xe writes carries it;
#  - mix (MIX="1 1 1 0 1 1": protocol, 2D-nonce and expiring transfers and
#    fee-token payers, interleaved): checked by the follower only (the
#    default node's lanes order senders differently), every transfer in.
# (xpipe_fin= counts refs freed at the next proposal's finalization poll: the
# last block's 150 are still out when the bench stops.)
# usage: tests/node/xe_pipe/run.sh <tlc>   (a stdin build0 like seed/tlc)
# env: XE_ONLY (run only the scenarios whose name contains it), W (work
# dir, default a temp dir)
set -eu
TL0C=$1
export TL0C
W=${W:-$(mktemp -d)}
mkdir -p "$W"
fail=0
B='ACCOUNTS=600 PER=3 FEED=0 RCW=0 BMS=500 NB_MAXTX=150 SIGNERS=4'
run() { # run <name> <same: 1 compare the chains> <env...>
  n=$1; same=$2; shift 2
  case $n in *"${XE_ONLY:-}"*) ;; *) skip=1; return 0 ;; esac
  skip=0
  o2=$(env "$@" W=$W CHECK=1 XE_PIPE=1 sh scripts/node-build/bench.sh 2>&1) || { echo "$o2"; echo "xe_pipe: FAIL ($n: xe bench)"; exit 1; }
  grep '^[BR] ' "$W/chain.raw" > "$W/chain.xe"
  echo "== $n"; echo "$o2" | grep '^RESULT'
  if [ "$same" = 1 ]; then
    o1=$(env "$@" W=$W CHECK=1 sh scripts/node-build/bench.sh 2>&1) || { echo "$o1"; echo "xe_pipe: FAIL ($n: default bench)"; exit 1; }
    grep '^[BR] ' "$W/chain.raw" > "$W/chain.seq"
    nb=$(grep -c '^B ' "$W/chain.seq" || :)
    if [ "$nb" -gt 2 ] && cmp -s "$W/chain.seq" "$W/chain.xe"; then echo "$n chain: ok ($nb blocks byte for byte)"
    else echo "$n chain: FAIL ($nb blocks; first difference: $(cmp "$W/chain.seq" "$W/chain.xe" 2>&1 | head -1))"; fail=1; fi
  fi
  o=$o2
}
want() { # want <name> <pattern> (in the xe run's output)
  [ "$skip" = 0 ] || return 0
  if echo "$o" | grep -q "$2"; then echo "$1: ok"; else echo "$1: FAIL"; fail=1; fi
}
run plain 1 $B
want "plain builder" '^RESULT blocks=[0-9]* txs=1800 .*all_built=1 .* xpipe=1 xpipe_in=1800 xpipe_fin=1650 xpipe_drop=0 '
want "plain check" '^RESULT check all_ok=1 blocks=1[0-9] builder_r3=[01] checker_r3=0$'
run feed 1 $B FEED=400
want "feed builder" '^RESULT blocks=[0-9]* txs=1800 .*all_built=1 .* xpipe=1 xpipe_in=1800 xpipe_fin=1650 xpipe_drop=0 '
want "feed check" '^RESULT check all_ok=1 blocks=1[0-9] builder_r3=[01] checker_r3=0$'
run txg 1 ACCOUNTS=800 PER=2 FEED=0 RCW=0 BMS=500 NB_MAXTX=150 SIGNERS=4 TXG=1 VALID=25
want "txg builder" '^RESULT blocks=[0-9]* txs=1600 .*all_built=1 .* xpipe=1 xpipe_in=1600 xpipe_fin=1500 xpipe_drop=0 '
want "txg check" '^RESULT check all_ok=1 blocks=1[0-9] builder_r3=[01] checker_r3=0$'
run decoy 1 $B NB_DECOY=3
want "decoy builder" '^RESULT blocks=[0-9]* txs=1800 .*all_built=1 .* xpipe=1 xpipe_in=1800 xpipe_fin=1650 xpipe_drop=0 .* xpipe_dead=[1-9][0-9]* '
want "decoy check" '^RESULT check all_ok=1 blocks=1[0-9] builder_r3=[01] checker_r3=0$'
run extra 1 $B NB_EXTRA=3
want "extra builder" '^RESULT blocks=[0-9]* txs=1800 .*all_built=1 .* xpipe=1 '
want "extra check" '^RESULT check all_ok=1 blocks=1[0-9] builder_r3=[01] checker_r3=0$'
run mix 0 ACCOUNTS=600 PER=3 FEED=0 RCW=0 BMS=500 NB_MAXTX=150 SIGNERS=4 MIX="1 1 1 0 1 1" VALID=25
want "mix builder" '^RESULT blocks=[0-9]* txs=1800 .*all_built=1 .* xpipe=1 xpipe_in=1800 xpipe_fin=[0-9]* '
want "mix check" '^RESULT check all_ok=1 blocks=[0-9]* builder_r3=[01] checker_r3=0$'
[ $fail = 0 ] && echo "xe_pipe: ok"
exit $fail
