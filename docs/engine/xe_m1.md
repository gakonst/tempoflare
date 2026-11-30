# xe M1: the serial kernel inside the offline builder

Status: X-M1 landed on main (6bab3e5, Nov 28 2026); the follow-ups below
(eviction coverage, transferWithMemo, the import's instructions) on top.
Code: src-tl/xe/xe_nb.tl (integration), xe_idx.tl (index), xe_nst.tl (the
node-state seam), xe_shadow.tl (TL_XE=2), xe_none.tl (the stub every other
build links), over src-tl/xe/xe_kern.tl unchanged
(docs/engine/xe_kernel_shape.md). Test: tests/node/xe_m1/run.sh. Bench:
scripts/engine/xe_m1_bench.sh.

## What runs

A STATE_FILES=xe build of the offline builder (scripts/node-build/build.sh;
bench.sh XE=1) links src-tl/xe/xe.files; with TL_XE=1 node/import.tl's plain
build branch (imp_build, no defer, no TL_PAR, no sub-blocks, no warm
workers, the batched write-back) asks `xe_run_tx(k)` before `exec_tx`:

1. At the first transaction of a run, `xe_detect` takes the longest run of
   admitted transactions from k (at most 4,096, or the run cap below), from
   their fields and senders alone: a 0x76 transaction of the chain on the
   expiring nonce key, no valid_after, fee payer, key authorization,
   authorization list or access list, a 65-byte secp256k1 signature, fees
   below 2^64, one call with no value into a TIP-20, transfer(to, amount)
   (selector 0xa9059cbb, exactly 68 bytes of calldata) or
   transferWithMemo(to, amount, memo) (0x95777d59, exactly 100 bytes: the
   kernel's XR_K_MEMO in the XR record's flags, the memo's bytes counted in
   the intrinsic gas and floor), with a clean recipient word and an amount
   below 2^128, the fee token named as a TIP-20 or left to the call's, a
   gas limit within the fork's cap, and hd_ftk's replay hash for this
   sender. T12 to T15 outside zones: from T14 the only change for this
   shape is that an account with a configuration commitment (TIP-1111) has
   its root key retired (RootKeyRetired for its sender), which the gather
   reads (xn_cc) and leaves to the generic path; the configurable roles'
   intrinsic gas is 0 without a fee payer, keychain, key authorization or
   configurable signature, which admission refuses.
2. `xe_gather` reads from the node state every value the run needs into
   the kernel's arenas (one mapping, the kernel's layout): the ring pointer;
   per token once a run its config (initialized, paused, the registry
   binding, policy 1, currency USD, the coinbase's validator token) and,
   for a fee token, the fee manager's balance and collected_fees; per
   account once a run its facts (an existing account with a nonce and no
   code, no receive policy: else the kernel's XF_SLOW / XF_POLICY) and its
   balance per token (2^128 or more: XF_WIDE); user_tokens[sender] when
   the fee token is left to the call (nonzero ends the run); seen[h] (nonzero
   ends the run: a hash the state has seen is the generic path's); the ring
   slots' keys (keccak256_many, 256 at a time), their values (the hashes the
   run evicts) into the kernel's ring, the trie keys of the slots the run
   creates, the evicted hashes' seen keys and a memo's digest (its three
   bloom bits) in one more keccak256_many pass, then the evicted entries'
   expiries into the kernel's seen table.
3. `xe_kernel` runs src-tl/xe/xe_kern.tl's xe_tx over the run until its
   first transaction that is not plain success (a rejection, a revert or
   the kernel's generic case): the kernel writes nothing for that one, so
   the run ends before it and the import runs it with exec_tx. The seen
   table is emptied right after (every live cell holds a hash in a ring
   slot of the run).
4. Each transaction the loop then asks for gets the kernel's outputs as
   exec_tx leaves them (`xe_take`): if_success, if_gas_used and the
   receipt tail (node/handler.tl hd_logs_build's layout: the bloom, then
   Transfer(from, to, amount) by the token, for transferWithMemo
   TransferWithMemo (topics [sig, from, to, memo], data amount) by the token
   as node/pc_tip20.tl np_t20_xfer_tail emits it after Transfer, then
   Transfer(payer, fee manager, fee) by the fee token, which hd_logs_build
   appends after the call's logs). The bloom starts from a template per
   (token, fee token, kind) holding the constant topics' bits, built once;
   the accounts' bits are cached per account and token, a memo's come from
   the gather's digest.
5. The run's writes go to the node state when the loop leaves the run
   (`xe_flush`, `xe_wb`): every balance that changed, collected_fees,
   the evicted seen entries zeroed, each transaction's seen entry and ring
   slot (offering the trie keys hashed at the gather), the ring pointer
   (wrapping at 3,000,000); each slot once, its final value, through its
   record handle. Only the transactions the loop took: when the loop stopped
   inside the run (its gas fit check, a deadline, a skip), the run is
   gathered and executed again for that prefix alone (nothing ran in
   between), then written back (`xe_rerun` counts these; 0 in the bench).

A transaction the kernel stopped at, once the loop took every one before
it, goes to exec_tx at once (the state is the one the kernel refused it in:
a new run would gather it only to stop there again). A run whose first
transaction the kernel refuses sets the run cap to 1, which doubles with
every run that runs whole: a ring that stays full (every transaction from
its slot on invalid until the slot's hash expires) costs a run of one per
transaction, not a gather of up to 4,096.

For the transactions of a run after its first, node/import.tl takes
imp_px_meta's answer (a TIP-20 payment, not a sub-block's: 16 | 4) from
`xe_owns(k)` without decoding them again; admission implies it (one
transfer or transferWithMemo call with exactly its static arguments, no
access list, authorization list or key authorization, the expiring nonce
key), and the shadow mode checks it for every admitted transaction.

Handoff: xe's first run after a generic transaction flushes exec's batched
writes into the node state (`tp_bat_flush`); before a generic transaction
and before exec_block_end, `xe_leave` writes back the pending run and drops
exec's per-block cache (`sx_reset`, as tempo.tl tp_cache_bound does) when xe
wrote. xe keeps no values across runs (only the index, keys, record
handles and the bloom templates, all constant), so the builder's retries,
rewinds and decoys need nothing from it.

## Checks

- tests/node/xe_m1/run.sh (scripts/test.sh val_full), on 2,000 accounts x 4
  transactions: TXG=1, the expiring MIX, MIX "1 1 1 1 4 1", TXG=1 with ZMIX
  "0 1 0 0" (every call transferWithMemo) and "45 55 0 0" (55%
  transferWithMemo), and three inputs on a ring that has come round
  (below): the chain with TL_XE unset and TL_XE=1 is cmp-identical; the
  shadow mode agrees on every admitted transaction; an HD_FT=0 validator
  imports the xe chain (RESULT check all_ok=1); xe_pass=0 where every
  transaction is xe's (txg, exp, memo, memx, evt), > 0 on the mixes and the
  full ring; xe_memo = xe_tx on memo (8,000) and 4,300 of 8,000 on memx;
  the canaries break the cmp.
- A ring that has come round: drivers/node_build.tl's test knob
  TL_NB_RING=<n> writes NonceManager's ring as alloc slots before the
  genesis anchor (so the generic path, xe and the check's validator, which
  gets them as S lines, all start from it): n slots from ring_ptr = 3,000,000
  - n / 2 on, wrapping to 0, each holding a hash of its offset with
  seen = 1 (expired from a block time of 1 s), every seventh with no seen
  entry, every eleventh the previous slot's hash again (a hash in two
  slots); TL_NB_RING_LIVE=<j + 1> gives offset j's hash seen =
  TL_NB_RING_LEXP (default 4) instead. The ev inputs build 2 s blocks. evt
  (TXG, n = 7,000): 7,000 evictions (xe_ev), the pointer wraps from
  2,999,999 to 0 inside a run (xe_wrap=1), the last 1,000 transactions find
  empty slots again. evf (evt with offset 1,000 live until 4 s): the ring is
  full from that slot in block 1, so the 2,000 transactions that reach it
  there are invalid on both paths (skip=2000, xe_pass=2000; the run cap
  keeps it to 16 runs) and go in block 2. evm (the mix, n = 4,000): generic
  and xe transactions evict in turn and the wrap falls in an xe run.
- Canaries: TL_XE_CANARY=1 adds 1 to the first recipient's balance of every
  run (every run: a block the builder builds again runs it again, which
  left the first-run-only canary spent on evf's discarded attempt);
  TL_XE_CANARY=2 (ev inputs) leaves out the write-back's zeroing of evicted
  seen entries.
- TL_XE=2 (shadow): per admitted transaction a run of one is planned, exec_tx
  runs, and the result, gas, log bytes (three logs for transferWithMemo),
  bloom, every slot xe would write (read back after flushing exec's batch,
  the evicted seen entry and the ring pointer included) and imp_px_meta's
  answer (check 13: 20) are compared; the first difference exits 70. On the
  bench's 48,000 TXG transfers: xe_sh_ok=48000.
- Eviction against the code as it landed (6bab3e5): on the bench's 48,000
  TXG transfers with a ring of 100,000 slots that has come round (the knob's
  S lines put into the input), the builder at 6bab3e5 and this one, each
  with TL_XE unset and TL_XE=1, print the same chain (sha256 of the B and R
  lines equal): no eviction bug was in the landed code.

## Pass reasons and node mode

RESULT's xe_why=<code>:<count>,... counts every transaction xe passed to
exec_tx by reason (the codes are listed above xe_no in src-tl/xe/xe_nb.tl):
1-5 the block (not the plain build branch, no replay hashes, the fork, a
zone, the header's words), 11-30 xe_admit's checks in order, 41-48 the
gather (accounts, tokens, balances, user_tokens, seen[h], the ring), 50 +
the kernel's status for the transaction it stopped at. On tests/node/xe_m1:
the mix passes 875 non-0x76 transactions (12) and 2,855 on 2D or protocol
nonces (16); the full ring passes 2,000 at 57 (XE_INV_RING) and 1,000 at 1
(the builder's rebuild of that block outside the plain branch).

The scoreboard devnet runs every fork from time 0 (T15), where
xe_block_begin refused every block until 82e302b (code 3 now names it).
xe now runs T12 to T15: tests/node/xe_m1's t15 input (val_full's genesis
with t14Time and t15Time 0) gives identical chains and an agreeing shadow
with every transaction xe's. Its HD_FT=0 validator check refuses block 1
with E_STATE_ROOT, with TL_XE unset as well: the builder and the validator
disagree on a chain with T14 and T15 from genesis, outside xe (not yet
investigated).

In the XE_PIPE=1 builder (drivers/node_build_xe.tl, 150-transaction
blocks, RCW=0), perf record -g of xe_exec_run puts about 55,000
instructions a transaction in recover_sender inside imp_execute (the
pipeline's blocks carry no sender hints there) and about 47,000 in the
state root, with TL_XE unset and set alike; xe_run_tx is about 13,000 and
the import less those drops from about 185,000 to 136,000 instructions a
transaction with TL_XE=1 (exec_tx_s 15,631 unset, 18,657 set). A
transaction xe refuses costs one admission, or a run of one after a
first-transaction refusal (the run cap), never a gather of the rest of the
block.

## Measurements

The exec window as the bench counts it (imp_execute less the roots, the
tenth argument's instructions:u), ACCOUNTS=1000 PER=48 FEED=4000 VALID=25
SIGNERS=2 TXG=1, 48,000 transfers, TL_XE=1, instructions a transaction
(deterministic: identical on every run); main before this change
(0758035, with the kernel reading XR records) against it:

| ring | phase | before | now |
|---|---|---|---|
| empty (the bench) | exec window | 21,683 | 20,665 |
| | gather | 6,325 | 6,366 |
| | kernel | 1,400 | 1,400 |
| | write-back | 3,557 | 3,560 |
| | the import's own | 10,401 | 9,339 |
| come round (100,000 slots, 2 s blocks) | exec window | 23,144 | 22,130 |
| | gather | 7,049 | 7,090 |
| | kernel | 1,634 | 1,634 |
| | write-back | 4,059 | 4,066 |
| | the import's own | 10,402 | 9,340 |

The generic path (TL_XE unset): 64,703 -> 64,617 on the empty ring. (At
6bab3e5, before the XR kernel: 21,467 -> 20,454.) The gather's +41 is the memo checks and the memo
message in its keccak pass.

Where the window goes now (perf record -e instructions:u -c 4000000 -g,
six runs, the samples between a block's first imp_execute1 sample and its
roots, scaled to the window; within about 5%): keccak256_many 3,860 (the
replay hash and seen key in hd_ftk_block, the ring key and two trie keys
in the gather; of it 1,100 is keccak8_group's lane set-up in tl code),
the state store's slot writes 3,350 (bk_state_sstore: the new seen and ring
records, their probes and page faults) and reads 1,790, the receipts'
trie puts 2,880 (imp_receipt_put: the encoding and the 600-byte tail's copy
into the trie), hd_ftk_block 3,140 with its keccak, xe_take 1,560
(1,900 before), xe_admit 780, xe_kernel 1,310. The cuts: imp_px_meta for
a run's transactions (about 900: xe_owns), xe_take's bloom from a template
and its fields by word (about 340), and on both paths hd_ftk_block's
payload copy by rlp_copy_s (about 100: 64,909 -> 64,803 generic). An
unrolled bloom OR in imp_receipt_tail was dropped (its extra lines are
past the scorecard's hand-written ratchet for about 30). Record handles made at the gather for
the seen and ring records (a new state_hint_mk) moved their creation out
of the write-back (-800 there) but cost more at the gather (+1,050 on the
empty ring, +1,700 come round): not kept.

Time: the bench box measured the empty-ring window at 1.64 us/tx at
6bab3e5 (docs/REAL_STATE.md "xe X-M1"); this change has no bench-box time
yet (the development machine's are direction only).

Budgets (comments on the functions): gather 1,400 ns/tx, kernel 250 ns/tx
(400-500 on that machine with the seen table's pages faulted in at start),
write-back 900 ns/tx.

## Files and hooks

- node/iface.tl: XE_PASS. node/import.tl: `xe_block_begin` before the loop,
  `xe_owns` before imp_px_meta, `xe_run_tx` / `xe_after` around exec_tx in
  the plain branch, `xe_leave` before exec_block_end. node/propose.tl:
  pr_us_exec. drivers/node_build.tl: xe_seed in nb_fund, xe_init after the
  anchor, the TL_NB_RING knob before it (nb_ring_fill), exec_us_f,
  exec_tx_s_f and xe_summary in RESULT (xe_tx, xe_pass, xe_runs, xe_rerun,
  xe_memo, xe_ev (evicted seen entries zeroed), xe_wrap (runs whose ring
  pointer wrapped), xe_g_ns, xe_k_ns, xe_w_ns and, with the counter,
  xe_g_ins, xe_k_ins, xe_w_ins).
- node/sources.sh links xe_none.tl unless STATE_FILES=xe (whose builds link
  src-tl/xe/xe.files after the node); bench.sh XE=1 builds nb-xe with
  STATE_FILES=xe and runs the builder with TL_XE=1, the CHECK validator
  with TL_XE unset; bench.sh prints "bench: input <path>" (stderr), which
  the test reads.
