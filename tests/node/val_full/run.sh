#!/bin/sh
# The full-state validator (scripts/node-devnet/build-validator.sh: drivers/sx_validator.tl
# over node/val_glue.tl, node/voter.tl and node/propose.tl) offline.
# usage: tests/node/val_full/run.sh <tlc>   (from the repository root; tlc:
#        a stdin build0 like seed/tlc, or tests/crypto/tlc.sh's TL0C)
# Pinned: blocks 0..200 of a 7-validator devnet (localnet, chain 1337,
# epoch 302400; scripts/node-devnet/val-input.sh output), its genesis.json,
# and validator 4's devnet ed25519 key and BLS share (test keys).
#  1. usage exit (2) without arguments.
#  2. the node input (genesis alloc as full state, then blocks 1..200
#     executed and committed over it) with SECONDS=0 on an unregistered
#     port: must print "node: caught up to 200 <block 200's hash>"
#     (every block's state root matched), and open the mempool file its
#     "M" line names and read its complete lines.
#     Its start line says TL_NSEND's default ran: "node: nsend <n> cpus
#     <c> members 6 buf <b>" with n >= 1 sender processes for its six
#     peers; a lone validator (tests/node/pipe_devnet's one-player
#     genesis and key) starts none: "node: nsend 0 ... members 0".
#  3. a key that is no genesis player: with share "-" it catches up and
#     prints "sx_validator: no share; following from epoch 0"; with a
#     share file it fails 4.
#  4. canaries: one genesis alloc storage value changed must stop the
#     catch-up at block 1; no block 0 must exit 1 (fail 60).
#  5. the voter hook driver (drivers/node_voter.tl, same hooks) over the same
#     blocks: every block valid, and node_propose builds the empty blocks
#     byte for byte (propose_match=150); every fourth block is only held,
#     never verified, and the next one is proposed on it (node_propose
#     verifies the held parent first: propose_held_match=50); every
#     eighth is certified while only held (node_certify verifies it, as a
#     validator restarted after its journaled notarize vote must:
#     certify_held=25 of 25, 48 of 48 in the t15 run). Every eighth
#     verified block is certified with its timestamp an hour past the
#     local clock, which must give 2 (not yet), then 1 at its own (the
#     reference votes only once its clock reaches a block's timestamp):
#     "clock 25 25 25", 48 of 48 in the t15 run.
#     Then the same driver over tests/node/devnet's t15 run (380 blocks,
#     290 with transactions): node_propose builds every block from its
#     transactions in the mempool, fed with a signature mutant, a
#     non-transaction, a duplicate and an included tx around them, and
#     must give the same block byte for byte (propose_match=285,
#     txblock_match=216). The mempool also gets the first
#     tx of the block before the previous one with its inclusion
#     forgotten: the selection drops it for its used nonce (nonce_stale)
#     instead of executing it. A mutant whose signature recovers no
#     sender is refused when decoded; one that recovers another sender is
#     held for that sender's fee token balance (build_fee) or its nonce
#     (nonce_gap), so nothing is executed twice (build_retry=0; the
#     selection before #121 executed 645 times again, #121's 30). With
#     argument 1 the driver seals every build after one executed tx (the
#     build deadline's cut): every proposal must still verify
#     (propose_ok=285, build_cut=28).
#     Kept state: each block executes once (self_kept=321: own builds kept
#     verified with their build's state; exec=380: the held blocks and the
#     mutants), also with every block finalized 3 blocks late (argument 2).
#     Nullified proposals: before every block with transactions numbered 3
#     mod 8 the driver first proposes a decoy in another view, verified and
#     never finalized; a transaction leaves the mempool only when a block
#     holding it is finalized, so the real proposal that follows still
#     carries all of them and is the block byte for byte (decoy_match=36 of
#     36 here, 68 of 68 in the mixnet run; with the mempool dropping
#     transactions on verify, 0 of 36 and 0 of 68). The decoys' builds
#     count in txs_built, and an entry used by an unfinalized ancestor is
#     skipped (nonce_stale) without being dropped.
#     Then over tests/node/rpc's devnet_dev stream (a tempo --dev chain,
#     120 blocks, 399 txs of every type: 0x76 with fee tokens, 2D nonce
#     keys, expiring nonces, sponsors, access keys): its headers carry no
#     consensus context, so each proposal must carry exactly the block's
#     transactions in order (nocontext_same=90 of 90, also after 7 decoys),
#     with two adjacent txs of one sender fed in swapped order (the later
#     nonce is parked and taken right after the earlier: fed_swapped=37)
#     and the last fed block's 0x76 txs on a nonce key fed again with
#     their inclusion forgotten (fed_again=26): a used 2D nonce is dropped
#     for its NonceManager nonce (in nonce_stale), a seen or expired
#     expiring nonce for its replay hash or valid_before (build_expired),
#     all before execution (build_skip=0, build_retry=0).
#     The same stream again with fee_held.txt's six transactions sent to
#     this validator alone before block 4 (P lines; made with cast mktx on
#     chain 1337 from the "test ... junk" accounts, the key authorization
#     with cast key-authorization sign and the tx re-signed around it):
#     a 0x76 tx sponsored by an account that holds nothing, a keychain tx
#     whose access key was never authorized, one whose own key
#     authorization limits pathUSD to 1 unit, setUserToken of a TIP-20
#     nobody holds by an account whose stored token (AlphaUSD) would pay,
#     a DEX swap of AlphaUSD and a setValidatorToken by accounts that hold
#     nothing. Each is held by the fee pre-check (build_fee=8, 2 without
#     them) and never executed (build_skip=0, build_retry=0, mp_strike=0;
#     the pre-check before them executed them: build_skip=16,
#     build_retry=1, mp_strike=5); the setUserToken one is dropped for its
#     used nonce once the account's real tx lands (nonce_stale=94), and
#     every block's transactions still come out (nocontext_same=90).
#     The 200 devnet blocks again with lowfee.txt sent to this validator
#     before block 20: an EIP-1559 transfer from a funded account at its
#     next nonce with a max fee of 1 wei, below every block's base fee
#     (node_load, chain 1337, "test ... junk" account 5). It is held
#     (build_basefee=1) and stays in the mempool, never executed or
#     struck (build_skip=0, mp_strike=0; before, every build executed it
#     and struck it until it was dropped: build_skip=3, mp_strike=1), as
#     tempo's pool keeps it queued until the base fee comes down.
#     The same blocks with gaslim.txt sent before block 20: 60 EIP-1559
#     transfers (node_load, accounts 5 and 6, nonces 0..29) with a 25M gas
#     limit each, so 20 of them fill the block's 500M by their limits while
#     they use about 1.5M. The selection takes them up to 4 blocks' worth
#     of limits and the build ends a block only when the next tx's limit no
#     longer fits the gas left, so every proposal from block 20 on carries
#     all 60 (txs_built=8160 over the 136 proposals; 2720, 20 a block, when
#     the selection stopped at one block of limits), each verifies
#     (propose_ok=150) and none is left out or struck.
#     The same blocks with strike.txt sent before block 20: four EIP-1559
#     transfers of one sender ("test ... junk" account 7, nonces 0..3,
#     cast mktx on chain 1337), nonce 0's with a 21,000 gas limit, under
#     its intrinsic gas, so every build executes it and leaves it out, and
#     with it nonces 1..3 (build_skip=12 over three builds). Only nonce 0
#     ran at the sender's nonce and is struck and dropped (mp_strike=1,
#     then nonce_gap=3); nonces 1..3 failed only for it and stay, so once
#     strike_again.txt sends a valid nonce 0 before block 40 every
#     proposal carries all four (txs_built=484, 4 in each of 121). Before,
#     a build struck every entry it left out: nonces 1..3 were dropped
#     with it (mp_strike=4) and every proposal carried the new nonce 0
#     alone (txs_built=121).
#     The node journal of a block holds what its transactions wrote back:
#     each tx writes only the accounts it changed (exec/tempo.tl
#     tp_write_back), not every account the block touched so far, and an
#     account exec only loaded is never written (tp_miss_acct records the
#     node's fields, #706), so the longest block journal is journal_max=17
#     records on t15 and 22 on the mixnet run (23 and 28 when a loaded
#     account was written once unchanged; 57 and 121 when every tx wrote all
#     of them; 56,083 on a replay of a 400 tx/s devnet's mempool, 6,696
#     after the first change).
#     Then the same driver over a mixed devnet run (mix.txt.gz,
#     scripts/mixnet/up.sh on a 7-slot localnet at T13: 5 tempo validators
#     and this validator in slot 5, scripts/node-devnet/load.sh with
#     MEMPOOL_OUT, so half the senders reached only its mempool): blocks
#     0..1200, of which the 183 in mix_tl.txt (77 with transactions, 235
#     txs) were built by the tl validator from its mempool and finalized
#     by the tempo validators. Each listed block must be the chain's at its
#     height, and every block of the run must be rebuilt byte for byte
#     (propose_match=900, propose_held_match=300, txblock_match=383).
#  6. the snapshot the node writes as it stops (node_stop, JOURNAL.snap):
#     the node input cut at block 150, then the full-state follower
#     (drivers/node_follow.tl) loads it (root ok) and imports 151..200 all
#     ok; epoch 0's identity (from the genesis outcome) is in it.
#  7. a restart from the validator's own block store (JOURNAL.blocks, which
#     every committed block is appended to): after a run over blocks
#     1..200, the genesis-only input must commit 1..200 from the store and
#     the input cut at 120 must commit 121..200 from it, with no peer and
#     no RPC; a canary cuts the store's last record short (torn at open):
#     the restart stops at 199.
# Exits 1 on any failure.
set -eu
TLC=$1
D=tests/node/val_full
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
fail=0
sh scripts/node-devnet/build-validator.sh "$TLC" "$OUT/val"
set +e
"$OUT/val" > "$OUT/o" 2>&1; c=$?
set -e
if [ $c = 2 ] && grep -q '^usage: sx_validator' "$OUT/o"; then echo "usage: ok"; else echo "usage: FAIL (exit $c)"; fail=1; fi
gzip -dc $D/devnet200.txt.gz > "$OUT/in.txt"
gzip -dc $D/genesis.json.gz > "$OUT/genesis.json"
PORT=$((20000 + $$ % 20000))
run() { "$OUT/val" $PORT "$(cat $D/signing.key.hex)" $D/signing.share "$OUT/genesis.json" 0 < "$1" > "$OUT/o" 2> "$OUT/e" || true; }
{ echo "M $OUT/mempool"; cat "$OUT/in.txt"; } > "$OUT/in_m.txt"
printf 'T 0x02c0\n02c1c0\nzz\nT 02c0\n\nT 0x02c2c0c0' > "$OUT/mempool"
run "$OUT/in_m.txt"
H=$(awk '$1 == "B" && $2 == 200 {print substr($3, 3)}' "$OUT/in.txt")
grep '^node:' "$OUT/o"
if grep -q "^node: caught up to 200 $H\$" "$OUT/o"; then echo "catch-up: ok"; else echo "catch-up: FAIL"; fail=1; fi
if grep -q '^node: nsend [1-9][0-9]* cpus [0-9]* members 6 buf [0-9]*$' "$OUT/o"; then echo "nsend default: ok"; else echo "nsend default: FAIL"; fail=1; fi
# TL_PAR's replay workers forced on: the validator turns them off below 8
# CPUs (node/val_glue.tl vg_par_default: a quarter of them), so a 4-CPU host
# would never run the path a 48-core box runs with 12. The same catch-up
# with TL_PAR=4 and 12 (TL_PAR_MIN=1; the U line prints TL_PAR's counts)
# must reach the same block 200 and digest (its blocks carry too few
# transactions for the workers to take one: par_blocks is printed, not
# required; tests/xe/big.sh's legs require it).
for p in 4 12; do
  { echo "U 1"; cat "$OUT/in.txt"; } > "$OUT/in_p.txt"
  TL_PAR=$p TL_PAR_MIN=1 "$OUT/val" $PORT "$(cat $D/signing.key.hex)" $D/signing.share "$OUT/genesis.json" 0 < "$OUT/in_p.txt" > "$OUT/o_p" 2> "$OUT/e_p" || true
  pb=$(sed -n 's/.* par_blocks=\([0-9]*\).*/\1/p' "$OUT/o_p" | tail -n 1)
  if grep -q "^node: caught up to 200 $H\$" "$OUT/o_p"; then echo "catch-up TL_PAR=$p: ok (par_blocks=${pb:-0})"
  else echo "catch-up TL_PAR=$p: FAIL (par_blocks=${pb:-none}; $(grep '^node: caught up\|^node: catch-up' "$OUT/o_p" | tr '\n' ' '))"; fail=1; fi
done
# its lines: two txs, a non-hex line, a duplicate, a blank line and a last
# line without its newline (read on a later poll)
if grep -q "^node: mempool $OUT/mempool ok\$" "$OUT/o" && grep -q '^node: mempool read 2 dup/bad 1/1$' "$OUT/o"; then echo "mempool source: ok"; else echo "mempool source: FAIL"; fail=1; fi
# a lone validator (one-player genesis): no peer, no sender (it stops at
# the missing genesis block right after its start line)
gzip -dc tests/node/pipe_devnet/genesis.json.gz > "$OUT/lone.json"
"$OUT/val" $PORT 54743dc5e24d2a413b159584c1226df6eccfc4caa8cd7b63c7cb56ff66cd60b5 tests/node/pipe_devnet/signing.share "$OUT/lone.json" 0 < /dev/null > "$OUT/o" 2> "$OUT/e" || true
if grep -q '^node: nsend 0 cpus [0-9]* members 0 buf [0-9]*$' "$OUT/o"; then echo "nsend lone: ok ($(grep '^node: nsend' "$OUT/o"))"; else echo "nsend lone: FAIL"; fail=1; fi
# a key that is no genesis player: without a share ("-") it catches up and
# follows as an observer (it joins through a reshare); with one it fails 4
NK=1111111111111111111111111111111111111111111111111111111111111111
"$OUT/val" $PORT $NK - "$OUT/genesis.json" 0 < "$OUT/in.txt" > "$OUT/o" 2> "$OUT/e" || true
if grep -q '^sx_validator: no share; following from epoch 0$' "$OUT/e" && grep -q "^node: caught up to 200 $H\$" "$OUT/o"; then echo "observer: ok"; else echo "observer: FAIL"; fail=1; fi
"$OUT/val" $PORT $NK $D/signing.share "$OUT/genesis.json" 0 < "$OUT/in.txt" > "$OUT/o" 2> "$OUT/e" || true
if grep -q 'sx_validator: fail 4$' "$OUT/e"; then echo "share of a non-player: caught"; else echo "share of a non-player: NOT caught"; fail=1; fi
awk '/^S /&&!d{$4="00000000000000000000000000000000000000000000000000000000000000ff"; d=1} {print}' "$OUT/in.txt" > "$OUT/alloc.txt"
run "$OUT/alloc.txt"
if grep -q '^node: catch-up failed at 1 ' "$OUT/o" && grep -q '^node: caught up to 0 ' "$OUT/o"; then echo "canary alloc: caught"; else echo "canary alloc: NOT caught"; fail=1; fi
grep -v '^R' "$OUT/in.txt" | head -3 > "$OUT/nogen.txt"
run "$OUT/nogen.txt"
if grep -q 'sx_validator: fail 60' "$OUT/e"; then echo "canary no genesis: caught"; else echo "canary no genesis: NOT caught"; fail=1; fi
STATE_FILES=full TL0C=${TL0C:-$TLC} sh scripts/node-witness/build-voter.sh tests/crypto/tlc.sh "$OUT/voter" > /dev/null
"$OUT/voter" < "$OUT/in.txt" > "$OUT/vall" || :
grep '^voter ' "$OUT/vall" | tee "$OUT/v"
grep -q '^clock 25 25 25$' "$OUT/vall" || { echo "certify ahead of the clock: FAIL ($(grep '^clock ' "$OUT/vall"))"; fail=1; }
grep -q ' valid=200 invalid=150 pending=200 final=200 finfail=0 .* propose_match=150 propose_held=50 propose_held_match=50 .* certify_held_tried=25 certify_held=25 nonce_stale=0 nonce_gap=0 ' "$OUT/v" || { echo "voter: FAIL"; fail=1; }
awk -v f=$D/lowfee.txt '$1 == "B" && $2 == 20 { while ((getline l < f) > 0) print l } { print }' "$OUT/in.txt" | "$OUT/voter" | grep '^voter ' | tee "$OUT/v"
grep -q ' propose_match=150 .* mp_in=1 .* mp_strike=0 .* build_skip=0 .* build_basefee=1' "$OUT/v" || { echo "base fee hold: FAIL"; fail=1; }
awk -v f=$D/gaslim.txt '$1 == "B" && $2 == 20 { while ((getline l < f) > 0) print l } { print }' "$OUT/in.txt" | "$OUT/voter" | grep '^voter ' | tee "$OUT/v"
grep -q ' finfail=0 .* txs_built=8160 .* mp_in=60 .* mp_strike=0 .* build_skip=0 build_cut=0 .* propose_ok=150 ' "$OUT/v" || { echo "gas limit selection: FAIL"; fail=1; }
awk -v f=$D/strike.txt -v g=$D/strike_again.txt '$1 == "B" && $2 == 20 { while ((getline l < f) > 0) print l } $1 == "B" && $2 == 40 { while ((getline l < g) > 0) print l } { print }' "$OUT/in.txt" | "$OUT/voter" | grep '^voter ' | tee "$OUT/v"
grep -q ' finfail=0 .* txs_built=484 .* mp_in=5 .* mp_strike=1 .* nonce_gap=3 build_skip=12 build_cut=0 .* propose_ok=150 ' "$OUT/v" || { echo "later nonces after a strike: FAIL"; fail=1; }
gzip -dc tests/node/devnet/t15.txt.gz | "$OUT/voter" > "$OUT/vall" || :
grep '^voter ' "$OUT/vall" | tee "$OUT/v"
grep -q '^clock 48 48 48$' "$OUT/vall" || { echo "certify ahead of the clock, t15: FAIL ($(grep '^clock ' "$OUT/vall"))"; fail=1; }
grep -q ' final=380 finfail=0 .* propose_tried=285 propose_match=285 propose_held=95 propose_held_match=95 txblock_tried=216 txblock_match=216 txs_built=280 build_retry=0 .* mp_inc=215 mp_bad=218 mp_seen=241 mp_strike=0 build_empty=0 certify_held_tried=48 certify_held=48 nonce_stale=284 nonce_gap=206 build_skip=0 build_cut=0 build_fee=8 build_time=0 build_expired=0 build_fallback=0 propose_ok=285 .* decoy_tried=36 decoy_built=36 decoy_match=36 .* journal_max=17 rcw_taken=0$' "$OUT/v" || { echo "builder: FAIL"; fail=1; }
# each block executes once: our own builds are kept verified with their
# build's state (self_kept: 285 proposals and 36 decoys), and verifying the
# 95 held blocks and the 285 state-root mutants executes only them on
# their parent's kept state (exec=380), also with every block finalized 3
# blocks late (argument 2), where re-applying the unfinalized ancestors
# took 3-4 executions per verification and proposal
# The same with two sender recovery workers (argument 3: propose.tl
# rcw_start, forked once the chain is loaded): each proposal waits for
# them to finish what was posted, and the selection must come out byte
# for byte as without them, with senders taken from the workers.
gzip -dc tests/node/devnet/t15.txt.gz > "$OUT/t15.txt"
for lag in 0 3; do
  "$OUT/voter" 0 $lag < "$OUT/t15.txt" | grep '^voter \|^bench ' | tee "$OUT/v"
  grep -q ' finfail=0 .* propose_match=285 .* txblock_match=216 .* decoy_match=36 self_kept=321 exec=380 ' "$OUT/v" || { echo "kept state, lag $lag: FAIL"; fail=1; }
done
"$OUT/voter" 0 0 2 < "$OUT/t15.txt" | grep '^voter ' | tee "$OUT/v"
grep -q ' final=380 finfail=0 .* propose_tried=285 propose_match=285 .* txblock_tried=216 txblock_match=216 txs_built=280 build_retry=0 .* mp_bad=218 .* rcw_taken=[1-9]' "$OUT/v" || { echo "recovery workers: FAIL"; fail=1; }
gzip -dc tests/node/devnet/t15.txt.gz | "$OUT/voter" 1 | grep '^voter ' | tee "$OUT/v"
grep -q ' final=380 finfail=0 .* propose_tried=285 .* build_skip=0 build_cut=28 .* build_fallback=0 propose_ok=285 ' "$OUT/v" || { echo "builder cut: FAIL"; fail=1; }
# The --dev chain (T14 at genesis, no consensus context): from T14 a
# proposal without a proposer key writes no context either (node/propose.tl
# pr_block_w), so each one is the dev block byte for byte (propose_match,
# txblock_match), and a decoy in another view is the same block (decoy_built 0).
gzip -dc tests/node/rpc/devnet_dev/stream.txt.gz | "$OUT/voter" | grep '^voter ' | tee "$OUT/v"
grep -q ' final=120 finfail=0 .* propose_tried=90 propose_match=90 .* txblock_tried=49 txblock_match=49 txs_built=328 build_retry=0 .* nonce_stale=92 nonce_gap=74 build_skip=0 build_cut=0 build_fee=2 build_time=0 build_expired=14 build_fallback=0 propose_ok=90 fed_swapped=37 fed_again=26 nocontext_tried=90 nocontext_same=90 decoy_tried=7 decoy_built=0 ' "$OUT/v" || { echo "builder dev chain: FAIL"; fail=1; }
# The same stream with every block finalized 3 blocks late (node/pr_held.tl):
# each proposal stands on unfinalized blocks whose transactions are still
# pooled, 28 of them expiring-nonce ones the selection meets. Each is
# skipped as an unfinalized ancestor's from the mark its block's
# verification or our seal left, with no replay-hash read in the parent
# state ("held <blocks> <marked> <skipped> <read>": skipped=28 read=0),
# and every proposal is the same (nocontext_same=90, txs_built=328).
# Canary: TL_PURGE=0 marks nothing and reads all 28 again.
gzip -dc tests/node/rpc/devnet_dev/stream.txt.gz | "$OUT/voter" 0 3 | grep '^voter \|^held ' > "$OUT/v"
grep -q ' txs_built=328 .* build_expired=28 .* nocontext_same=90 ' "$OUT/v" && grep -q '^held [1-9][0-9]* [1-9][0-9]* 28 0$' "$OUT/v" && echo "held: $(grep '^held ' "$OUT/v"): ok" || { echo "held, lag 3: FAIL ($(grep '^held ' "$OUT/v"))"; fail=1; }
gzip -dc tests/node/rpc/devnet_dev/stream.txt.gz | TL_PURGE=0 "$OUT/voter" 0 3 | grep '^voter \|^held ' > "$OUT/v"
if grep -q ' txs_built=328 .* nocontext_same=90 ' "$OUT/v" && grep -q '^held 0 0 0 28$' "$OUT/v"; then echo "held canary (TL_PURGE=0 reads them all): caught"; else echo "held canary: FAIL ($(grep '^held ' "$OUT/v"))"; fail=1; fi
gzip -dc tests/node/rpc/devnet_dev/stream.txt.gz | awk -v f=$D/fee_held.txt '$1 == "B" { b = $2 } $1 == "R" && b == 4 { while ((getline l < f) > 0) print l } { print }' | "$OUT/voter" | grep '^voter ' | tee "$OUT/v"
grep -q ' final=120 finfail=0 .* propose_tried=90 .* txs_built=328 build_retry=0 .* mp_strike=0 .* nonce_stale=94 nonce_gap=74 build_skip=0 build_cut=0 build_fee=8 build_time=0 build_expired=14 build_fallback=0 propose_ok=90 .* nocontext_tried=90 nocontext_same=90 ' "$OUT/v" || { echo "builder fee pre-check: FAIL"; fail=1; }
gzip -dc $D/mix.txt.gz > "$OUT/mix.txt"
m=$(awk 'NR == FNR { h[$1] = "0x" $2; t[$1] = $3; next } $1 == "B" && ($2 in h) && h[$2] == $3 { n++; if (t[$2] > 0) { w++; x += t[$2] } } END { print n + 0, w + 0, x + 0 }' $D/mix_tl.txt "$OUT/mix.txt")
if [ "$m" = "183 77 235" ]; then echo "mixnet tl-built blocks in the chain: ok"; else echo "mixnet tl-built blocks in the chain: FAIL ($m)"; fail=1; fi
"$OUT/voter" < "$OUT/mix.txt" | grep '^voter ' | tee "$OUT/v"
grep -q ' final=1200 finfail=0 .* propose_tried=900 propose_match=900 propose_held=300 propose_held_match=300 txblock_tried=383 txblock_match=383 txs_built=646 build_retry=0 .* build_empty=0 certify_held_tried=150 certify_held=150 nonce_stale=506 nonce_gap=376 build_skip=0 .* build_fallback=0 propose_ok=900 .* decoy_tried=68 decoy_built=68 decoy_match=68 .* journal_max=22 rcw_taken=0$' "$OUT/v" || { echo "mixnet builder: FAIL"; fail=1; }
# 6: the snapshot after SECONDS (exit 3 on removal writes the same one)
awk '/^B 151 /{exit} {print}' "$OUT/in.txt" > "$OUT/in150.txt"
"$OUT/val" $PORT "$(cat $D/signing.key.hex)" $D/signing.share "$OUT/genesis.json" 0 "$OUT/j" < "$OUT/in150.txt" > "$OUT/o" 2> "$OUT/e" || true
grep '^snapshot ' "$OUT/o" || :
STATE_FILES=full TL0C=${TL0C:-$TLC} sh scripts/node-follow/build.sh tests/crypto/tlc.sh "$OUT/nf" > /dev/null
{ echo "C 1337"; echo "E 302400"; echo "U $OUT/j.snap"; awk '/^B 151 /{p=1} p' "$OUT/in.txt"; } | "$OUT/nf" > "$OUT/f" 2>&1 || true
grep '^snapshot_load' "$OUT/f" || :
if grep -q '^snapshot_load 150 .* snapshot_root=ok' "$OUT/f" && grep -q '^summary blocks=50 first=151 last=200 .* all_ok=50 ' "$OUT/f" &&
   [ "$(od -An -tu8 -j136 -N8 "$OUT/j.snap" | tr -d ' ')" = 1 ]; then echo "snapshot handoff: ok"; else echo "snapshot handoff: FAIL"; fail=1; fi
# 7: a restart resumes from the validator's own block store (JOURNAL.blocks)
st() { "$OUT/val" $PORT "$(cat $D/signing.key.hex)" $D/signing.share "$OUT/genesis.json" 0 "$OUT/r" < "$1" > "$OUT/o" 2> "$OUT/e" || true; }
awk '/^B 1 /{exit} {print}' "$OUT/in.txt" > "$OUT/in0.txt"
awk '/^B 121 /{exit} {print}' "$OUT/in.txt" > "$OUT/in120.txt"
st "$OUT/in.txt"; st "$OUT/in0.txt"
r0=$(grep -c "^node: from the block store 200 blocks 1..200$\|^node: caught up to 200 $H$" "$OUT/o")
st "$OUT/in120.txt"
r1=$(grep -c "^node: from the block store 80 blocks 121..200$\|^node: caught up to 200 $H$" "$OUT/o")
if [ "$r0" = 2 ] && [ "$r1" = 2 ]; then echo "restart from the block store: ok"; else echo "restart from the block store: FAIL ($r0 $r1)"; fail=1; fi
# canary: a torn last record is cut at open, and the restart stops below it
sz=$(wc -c < "$OUT/r.blocks"); truncate -s $((sz - 10)) "$OUT/r.blocks"
st "$OUT/in0.txt"
if grep -q '^node: from the block store 199 blocks 1..199$' "$OUT/o" && grep -q '^node: caught up to 199 ' "$OUT/o"; then echo "canary torn store: caught"; else echo "canary torn store: NOT caught"; fail=1; fi
if [ $fail = 0 ]; then echo "val_full: ok"; else echo "val_full: FAIL"; exit 1; fi
