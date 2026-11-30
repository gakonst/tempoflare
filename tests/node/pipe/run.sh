#!/bin/sh
# The pipelined propose (node/pipe.tl; docs/ARCHITECTURE.md "Pipelined
# propose") on the in-memory node, against the non-pipelined builder. The
# offline builder (scripts/node-build/bench.sh, drivers/node_build.tl) with
# deterministic timestamps (each block BMS after the last; TL_PIPE_TS=BMS
# gives the block executed ahead the timestamp the next call passes), the
# whole pool in before the first block (FEED=0), no recovery workers and a
# per-block cap of executed transactions (NB_MAXTX: the rest cut, left for
# the next blocks), built without the pipeline and with it
# (PIPE_PROPOSE=1 TL_PIPE=1, node/pipe_st_full.tl's store fake rooting at
# once): every scenario's chain (the B and R lines: each block's digest and
# bytes) must be the same byte for byte, and the pipelined chain imported
# by the default full validator as a follower, every block executed and its
# state root checked (check all_ok=1). Scenarios:
#  - plain: 600 accounts x 3 transfers, 150 a block: every block after the
#    first executed in the call before it (pp_piped = blocks - 1, pp_fresh=1,
#    no drop, no re-execution, nothing left to vt_node_propose);
#  - blockhash (BH=1: half the transfers read the parent's hash by
#    BLOCKHASH or the EIP-2935 history contract): the block executed ahead
#    reads its provisional parent's hash, so it executes again once the
#    real one is known (pp_reexec > 0), and its root and receipts carry the
#    real hash;
#  - depths (BH=2: hashes at depths 0 to 259) with the store refusing every
#    third deferral (TL_PIPE_REFUSE=3: rooted at once, pp_local > 0);
#  - decoy (NB_DECOY=3: before every third block a proposal on the same
#    parent in another view, never finalized): the decoy takes the block
#    executed ahead, the real proposal drops the one executed on the decoy
#    (pp_drop > 0) and builds again (pp_fresh > 1).
#  - extra (NB_EXTRA=3: every third block carries 300 bytes of header extra
#    data, as a validator's proposal carries its DKG dealer log): the
#    pipeline carries it in the header it seals (node/pipe.tl "Extra
#    data"), so no block goes the old way (pp_idle=0, pp_fresh=1, no drop)
#    and the chain holds block 3's extra data. Before that fix every one
#    of those blocks idled the pipeline, as the two a restarted lone
#    validator proposes with its log again did (tests/node/pipe_devnet
#    step 4; bugrev/pipe_extra_idle).
# usage: tests/node/pipe/run.sh <tlc>   (a stdin build0 like seed/tlc)
# env: PIPE_ONLY (run only the scenarios whose name contains it)
set -eu
TL0C=$1
export TL0C
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
fail=0
B='ACCOUNTS=600 PER=3 FEED=0 RCW=0 BMS=500 NB_MAXTX=150 SIGNERS=4'
run() { # run <name> <env...>: both builds, chains compared, the pipelined one checked
  n=$1; shift
  case $n in *"${PIPE_ONLY:-}"*) ;; *) skip=1; return 0 ;; esac
  skip=0
  o1=$(env "$@" W=$W CHECK=1 sh scripts/node-build/bench.sh 2>&1) || { echo "$o1"; echo "pipe: FAIL ($n: sequential bench)"; exit 1; }
  grep '^[BR] ' "$W/chain.raw" > "$W/chain.seq"
  o2=$(env "$@" W=$W CHECK=1 PIPE_PROPOSE=1 TL_PIPE=1 TL_PIPE_TS=500 sh scripts/node-build/bench.sh 2>&1) || { echo "$o2"; echo "pipe: FAIL ($n: pipelined bench)"; exit 1; }
  grep '^[BR] ' "$W/chain.raw" > "$W/chain.pp"
  echo "== $n"; echo "$o1" | grep '^RESULT'; echo "$o2" | grep '^RESULT'
  nb=$(grep -c '^B ' "$W/chain.seq" || :)
  if [ "$nb" -gt 2 ] && cmp -s "$W/chain.seq" "$W/chain.pp"; then echo "$n chain: ok ($nb blocks byte for byte)"
  else echo "$n chain: FAIL ($nb blocks; first difference: $(cmp "$W/chain.seq" "$W/chain.pp" 2>&1 | head -1))"; fail=1; fi
  o=$o2
}
want() { # want <name> <pattern> (in the pipelined run's output)
  [ "$skip" = 0 ] || return 0
  if echo "$o" | grep -q "$2"; then :; else echo "$1: FAIL"; fail=1; fi
}
run plain $B
want "plain builder" '^RESULT blocks=[0-9]* txs=1800 .* all_built=1 .* pp=1 pp_piped=[1-9][0-9]* pp_fresh=1 pp_pre=[1-9][0-9]* pp_reexec=0 pp_drop=0 pp_idle=0 pp_local=0$'
want "plain check" '^RESULT check all_ok=1 blocks=1[0-9] builder_r3=[01] checker_r3=0$'
run blockhash $B BH=1
want "blockhash builder" '^RESULT blocks=[0-9]* txs=1800 .* all_built=1 .* pp=1 pp_piped=[1-9][0-9]* pp_fresh=1 pp_pre=[0-9]* pp_reexec=[1-9][0-9]* pp_drop=0 pp_idle=0 '
want "blockhash check" '^RESULT check all_ok=1 blocks=1[0-9] builder_r3=[01] checker_r3=0$'
run depths $B BH=2 TL_PIPE_REFUSE=3
want "depths builder" '^RESULT blocks=[0-9]* txs=1800 .* all_built=1 .* pp=1 pp_piped=[1-9][0-9]* .* pp_idle=0 pp_local=[1-9][0-9]*$'
want "depths check" '^RESULT check all_ok=1 blocks=1[0-9] builder_r3=[01] checker_r3=0$'
run decoy $B NB_DECOY=3
want "decoy builder" '^RESULT blocks=[0-9]* txs=1800 .* all_built=1 .* dcy=[1-9] pp=1 pp_piped=[1-9][0-9]* pp_fresh=[2-9][0-9]* pp_pre=[1-9][0-9]* pp_reexec=0 pp_drop=[1-9][0-9]* pp_idle=0 '
want "decoy check" '^RESULT check all_ok=1 blocks=1[0-9] builder_r3=[01] checker_r3=0$'
run extra $B NB_EXTRA=3
want "extra builder" '^RESULT blocks=[0-9]* txs=1800 .* all_built=1 .* pp=1 pp_piped=[1-9][0-9]* pp_fresh=1 pp_pre=[1-9][0-9]* pp_reexec=0 pp_drop=0 pp_idle=0 pp_local=0$'
want "extra check" '^RESULT check all_ok=1 blocks=1[0-9] builder_r3=[01] checker_r3=0$'
# block 3's extra data in its header: rlp b9012c, then (i * 7 + 3) & 255
[ "$skip" = 1 ] || grep -q '^R .*b9012c030a11181f262d343b' "$W/chain.pp" || { echo "extra chain: FAIL (no block carries NB_EXTRA's extra data)"; fail=1; }
[ $fail = 0 ] && echo "pipe: ok"
exit $fail
