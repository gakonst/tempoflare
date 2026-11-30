# Parallel block building: sender shards, a merge commit, and what is left serial

> Outcome (Nov 27): dropped. Parallel building lost to the serial builder on the bench box (section 11), so none of its code is on main; it stays on wip/w5-par3 (also wip/w5-par2, wip/w5-par) behind TL_PAR_MERGE=1. This note keeps the design, the measurements and why it lost.

Status: design + prototype (wip/w5-par, TL_PAR_MERGE=1), Nov 26; phase 2
(warm workers, the workers' receipts and receipts root) in section 9. Every number
here is from the shared 5-vCPU Hand under the parent's builds (load 2.5-4.5):
direction only, never a result. Workload: txgen's tip20 preset in the offline
builder bench (scripts/node-build/bench.sh, ACCOUNTS=8000 PER=4 MIX="0 0 0 0 1"
VALID=25, then nb 500 4000 ...: 7 blocks, 8,000 + 6 x 4,000 0x76 TIP-20
transfers of pathUSD on expiring nonces).

## 1. Where today's builder TL_PAR loses

Measured with TL_PAR_TIME=2 (thread CPU) and perf (scripts/prof.sh, TL_SYMS=1),
main 9faf8d68, TL_PAR=4:

- **Nothing conflicts.** par_rep=32000 par_run=0 par_trust=32000: every record
  is taken by the trusted commit, no refusals. The FeeManager balance and
  collected fees and the recipients' balances are delta windows (exec/tempo.tl
  px_*), the ring pointer (Nonce slot 3) is guessed exactly by TL_PAR_XPTR, and
  seen[]/ring[] keys are unique per transaction. So the question is cost, not
  conflicts.
- **The committer is ~12 us/tx of serial CPU** (perf, committer process, 676 ms
  in imp_execute1 for 32,000 txs = 21 us/tx including the state root):
  exec_par_trust 4.6 us/tx (record walk, other-writer checks, the write buffer
  px_bw_putw 1.7 with its first-touch faults), px_bw_flush -> bk_state_sstore
  3.0 (st_smk: slot-key keccak and st_probe misses), receipts 2.0
  (imp_receipt_put 1.0, receipts trie 1.0), the per-block fork 1.2-1.5
  (par_fork_us 37.7 ms over 7 blocks), waiting in sched_yield 2.7, the state
  root 3.9 (not counted as serial execution here).
- **A forked worker runs a transaction 2.06x slower than serial**: hd_aa 50 us
  of CPU per tx in the workers against 24.3 serially (par_wx 60 us/tx with the
  recorder). 13% of worker samples are the kernel, mostly zero-fill faults in
  hd_mc_get (the 32 MiB slot-digest cache is wiped at the fork, exec_nocow_fresh)
  and copy-on-write in st_jslot/st_snew; st_probe is 12.5% (the state table is
  cold in a fresh fork); recording (px_r_slot, px_hints 3.7%) the rest.
- Net on this Hand: TL_PAR=4 exec-minus-root 31.5 us/tx against serial 31.7
  (syms build), and 20-23 vs 26-29 in the parent's quieter runs. With 4
  workers at 50-60 us/tx the workers alone bound the block at 12-15 us/tx; the
  committer adds its ~12 behind them.

So two things stop the builder, in this order: the committer's serial ~12 us/tx
(6x over the 2 us/tx budget of 100k TPS on 8 cores), and the workers' 2x
per-tx penalty from per-block forks.

## 2. Design

Same workers and records as TL_PAR's sender-affinity build (import.tl
imp_px_child_aff, exec_par_run), a different commit:

    workers (sender shards)                       committer
    1. run own senders' txs in block order,
       records into the TL_PAR region
    2. fold own records -> key table (pm_wbuild)
       publish ready[w] = gen
    3. barrier on every ready[]; for each own
       key: probe the others' tables; the
       lowest worker touching a key merges it
       (pm_wmerge: pm_fold + pm_rule), lists
       the keys it writes; publish done[w]=gen     4. wait done[] (pm_plan); check every
                                                      header is a record, no worker bad
                                                   5. per tx, in order: status, gas, logs,
                                                      bloom from its record (pm_tx), the
                                                      receipt, cumulative gas
                                                   6. write the W lists once (pm_end /
                                                      pm_apply); exec_block_end; roots

Shared memory (node/handler_pm.tl pm_sh, nd_mmap_shared before the first
fork): a control page (per worker: ready gen, phase-1 reason, done gen,
phase-2 reason; each word has one writer, its worker) and one table per
worker (header, 2^17 index cells, up to 2^16 336-byte entries, a list of up
to 2^16 entry indices). A table has one writer, its worker; others read it
only after its ready word, and in phase 3 a worker writes only entries of its
own table for keys it leads, which no other worker reads after the barrier
(a non-leader never folds, and the leader is the lowest index). No atomics,
no CAS: x86 TSO orders the stores before the ready/done word. The prototype
spins with sched_yield and a 2 s timeout (a dead worker turns the block into a
per-record commit); production sleeps on the done word with FUTEX_WAIT as
imp_px_bar does.

A table entry per key (slot, account, or an account's storage-presence
pseudo-key PM_K_AST): last written value, the first read's value (the block's),
flags (written, written exactly, read exactly, delta window, ring pointer),
the summed net debits and credits of the worker's transactions, the least
slack (value seen minus value needed) over its delta-window reads, and the
account fields.

### Determinism: why the merged block equals the serial one

Let K be a key and V_k its value before transaction k in serial order.

1. A key touched by one worker: that worker ran every transaction touching K
   in block order on the block's state plus its own earlier transactions, so
   its reads of K are the serial ones and its last value is the serial final.
2. A key read exactly by v and written by u != v (or written exactly by two
   workers, or an account written by two): refused (rule 32/35), the block
   takes the per-record commit. A missing account (R_EXISTS != 1, R_ACCT not
   found) and R_HASST are reads of the account and of its storage pseudo-key;
   any slot write of the account by another worker refuses the block (35).
3. A key touched by several workers, only as a delta window (every read
   additive with a need, every write read+d): in worker w transaction k saw
   U_k = base + (w's earlier deltas). Serially V_k = U_k + (others' earlier
   deltas) >= U_k + NEG_others, where NEG_others is the sum of every other
   worker's per-transaction net debits of K (credits are >= 0). The recorder's
   need is the least V for which the transaction behaves identically (the
   same check px_dchk applies today, covering storage-gas zero-ness), so if
   slack_w = min_k (U_k - need_k) >= NEG_others for every worker w, every
   transaction sees a value that passes all its checks the same way, and the
   final is base + the sum of all deltas (rule 33 checks
   min_w(slack_w + neg_w) >= NEG_total; rule 34 keeps it below 2^128).
4. Ring pointer (Nonce slot 3, the only shared counter): every worker checks
   its own records against the block order: its k-th expiring transaction
   (k counted over the whole block, workers know the order) read x0 + k and
   wrote x0 + k + 1 exactly once (reasons 11, 17, 21); untagged records never
   touch it. With every transaction a record (step 4), by induction the serial
   pointer before the k-th expiring tx is x0 + k, so each record's guessed
   read was the serial value, and the final is x0 + E (checked, 31). ring[s]
   and seen[] keys are then the serial ones and unique, so case 1 covers them.
   (An alternative that tolerates skipped transactions: the committer assigns
   slots, workers precompute seen/ring keys for each candidate slot; not
   needed while any skip already sends the block to the per-record commit.)
5. Gas, refunds, warm/cold (EIP-2929 sets are per transaction), logs and
   their bloom are functions of the transaction's reads, which 1-4 make
   serial; the committer takes them from the record in block order and sums
   cumulative gas there, so receipts are the serial ones.
6. Anything else refuses the whole block before the committer has written
   anything (packed/capped windows, code, destroys, config commitments, values
   at or above 2^128, a full table, a system or skipped tx, a missing record,
   a dead worker): the per-record commit then replays the records exactly as
   today. A build cut short after the merge decision (gas limit, deadline)
   replays the kept prefix's records in order with every read checked (pm_end).

Writes reach the state in a different order (worker 0's list, then 1's ...),
as px_bw_flush already does; roots do not depend on it.

### Fallback rules (pm_why)

| code | refused because |
|---|---|
| 11/17/21 | ring pointer read or write off the block-order guess, or an expiring tx not advancing it once |
| 12 | a worker's table full (2^16 keys) |
| 13 | a delta window that is packed or capped, not found, or >= 2^128 |
| 15 | a record entry kind the fold does not take |
| 19, 20 | an emptied account, a code / destroy / commitment write |
| 31 | the merged ring pointer is not start + expiring txs |
| 32 | several workers on a key, not all delta windows (exact read or write) |
| 33 | a worker's slack short of the other workers' debits |
| 35 | storage one worker found missing, another wrote |
| 41-44 | a system, skipped or unrecorded transaction, or one with no worker |
| 52, 53, 54 | another worker refused, or a worker's table did not come in time |

## 3. Cost model and what was measured

Per transaction (us), 7 blocks / 32,000 txs, TL_PAR=2-4, all 7 blocks merged
(pm_blocks=7 pm_fall=0), chains byte-identical to the serial build:

| part | today (trusted commit) | merge commit, prototype | needed for 100k/8 cores |
|---|---|---|---|
| committer: record walk + checks | 4.6 | 0 (pm_plan ~0.01: headers + 2W words) | 0 |
| committer: state writes | 3.0 | 3.3-4.5 (pm_apply: 3.3 keys/tx at 1.0-1.4) | ~0.5 (off the committer) |
| committer: receipts | 2.0 | 2.0-3.1 (pm_loop) | ~0.3 |
| committer: fork | 1.2-1.5 | 1.2-1.5 | 0 (persistent workers) |
| workers: run (CPU) | 50-60 | 50-60 | <= 25 (warm workers, hd_ft lane) |
| workers: fold + merge | - | in pm_wait (see below) | ~1 |

pm_wait_us (1.5-2.1 s for 32,000 txs) is the committer waiting for the
workers' runs plus fold and merge: in the prototype the committer does not
overlap the workers at all, so on 5 shared vCPUs wall time is worse than the
trusted commit's (56-70 vs 34-44 us/tx exec-minus-root at load 4.5). The
merge moved the record walk off the committer (4.6 -> ~0) but the committer
still spends ~6-7 us/tx on state writes and receipts.

So the merge commit is the protocol, not yet the speed. The serial part left
is now only what touches the committer's private state and the receipt list:

1. **State writes (3.3-4.5 us/tx)**: in the in-memory node the committer owns
   the state (store/state.tl, private memory), so 3.3 key writes per tx stay
   serial at ~1.2 us each (st_smk keccak of the slot key + st_probe misses).
   Two steps: (a) the workers compute the hashed slot keys (they already
   hash them for exec) and pm_apply calls a state_sstore_h that takes them
   (hook below): ~halves it; (b) in the engine (docs/ENGINE.md section 3)
   the merged lists are the write-set stream: every key has exactly one
   leader, so each worker can hand its list to the root workers / the
   resident record table shard that owns the key hash, and the committer's
   only serial step is publishing "block N's lists are final".
2. **Receipts (2-3 us/tx)**: a worker can encode each receipt (status, logs,
   bloom) without cumulative gas; the committer prefix-sums gas and patches
   one field, and the receipts root moves to the sealer (SEAL=1 already does
   imp_rq_roots there).
3. **Overlap**: block N's merge and apply run while N+1's workers execute;
   workers then need N's merged writes in their state, which is exactly the
   lists (each worker applies every list, as node/vpx.tl mirrors a write set).
4. **The worker penalty**: persistent workers (TL_WARM_BUILD's vpx pool) keep
   hd_mc and the state warm; per-block forks cost 1.2-1.5 us/tx on the
   committer and 2x on every transaction.

With 1+2, the committer per tx is: header check 0.05, gas prefix 0.05,
receipt patch 0.1, list publish ~0: well under 2 us; the remaining serial
step of the block is the root and seal pipeline (ENGINE, deferred roots).

## 4. How it plugs in

- propose.tl pr_build -> imp_execute(0) -> imp_execute1, build mode only
  (imp_build=1, sender affinity, per-block forked workers: not the vpx pool,
  not imports). Hooks in node/import.tl (15 lines): TL_PAR_MERGE read and
  pm_init in imp_px_init, pm_wbuild after a worker's transactions in
  imp_px_child_aff, pm_plan before the transaction loop, pm_tx as the first
  branch of imp_px_exec, pm_end before exec_block_end. Everything else is the
  checked node/handler_pm.tl (no @trusted, no @legacy). import.tl's
  imp_pxs_hash and imp_px_sched_put became checked to pay for the hook lines
  (hand_written_lines -12).
- Off by default; with TL_PAR_MERGE unset nothing changes (no mapping, no
  table, the same per-record path), so the replay/TL_PARX and in-memory node
  paths are byte-identical.
- An import (followers, verify) could use the same merge for blocks of this
  shape, but it must keep system transactions and the per-record error
  semantics; not attempted.

## 5. Typestate

The per-block protocol as a session (docs/TYPESTATE.md), proposed for the
production version (the prototype keeps imp_pm_on as a plain flag inside the
legacy imp_execute1):

    session PmBlock {
        -> PmForked by pm_arm;              the workers forked with tables of this gen
        PmForked -> PmMerged by pm_plan;    every done word in, every rule held
        PmForked -> by pm_fall;             any refusal: the per-record commit
        PmMerged: pm_tx;                    a receipt from a record, in order
        PmMerged -> by pm_end;              lists written (or the cut replayed),
                                            before exec_block_end
        drain pm_fall;
    }

so a pm_tx after pm_end, a block end without pm_end, or a merged block that
also runs the per-record commit is a compile error. Worker side: session
PmTable { -> PmFolded by pm_wbuild; PmFolded -> by pm_wmerge; } with the
ready/done words as the only cross-process handoff (tokens do not cross
forks: the generation number is re-minted per process).

## 6. Hooks wanted from the hd_aa / precompile owners

1. If the hd_ft fast lane runs in TL_PAR workers, keep emitting px records
   (or, better, emit the fold entries directly: key, value, delta, need),
   so the worker skips both the record and its walk.
2. store/state.tl: state_sstore with a precomputed hashed slot key (and
   account hash), for pm_apply; the worker has the hashes.
3. A receipt encoder that takes cumulative gas as a patch (for 3.2).
4. The recorder's need for additive windows should stay "the least value with
   identical behaviour, zero-ness included": the determinism argument
   rests on it exactly as px_dchk does.

## 7. Tests

tests/node/par/merge.sh: the bench input built serially, with TL_PAR=2/3 and
TL_PAR=2/3 TL_PAR_MERGE=1: the printed chains (genesis, blocks, receipts) are
byte-identical and pm_blocks > 0; TL_PAR_CANARY=5 (every ring guess one too
high) with TL_PAR_MERGE=1 must refuse every block (pm_fall > 0) and still give
the identical chain; bench.sh CHECK=1 imports the merged chain with the full
validator (RESULT check all_ok=1).

## 8. Checks run (branch wip/w5-par, Hand)

- scripts/bootstrap.sh: ok (seed/tlc == stage1 == stage2).
- scripts/scorecard.sh --check: ok; hand_written_lines 45632 -> 45620
  (lowered in docs/scorecard.txt), no new @trusted, no new legacy file.
- scripts/meter.sh --check: ok.
- tests/node/par/merge.sh: ok (4 blocks, every block merged at TL_PAR=2 and
  3, the printed chain identical to the serial build's; the ring canary
  refused every block and still gave the serial chain).
- The bench input above (8,000 accounts, 32,000 txs): serial, TL_PAR=4 and
  TL_PAR=2/3/4 TL_PAR_MERGE=1 print the same chain (sha256 0bc6c7ae...),
  pm_blocks=7 pm_fall=0; TL_PAR_CANARY=5 with the merge: pm_fall=7 (why 11),
  the same chain.
- GROUP=val_full scripts/test.sh: val_full, par (tests/node/par/run.sh, the
  TL_PAR/TL_PARX import and build paths with TL_PAR_MERGE unset) and
  build_bench PASS; synth and the rest of the group were still running on
  the loaded Hand when this was written (log: ~/w5par/vf.log there).

## 9. Phase 2: warm workers, the workers' receipts and receipts root

Merged builds now run on TL_WARM_BUILD's persistent workers (node/vpx.tl,
the mailbox imp_wm_hand posts to), so there is no per-block fork:

- **Waits.** Each worker publishes its table's generation and the others
  sleep on it (FUTEX_WAIT, woken by its FUTEX_WAKE; node/import.tl
  imp_pm_bar, 2 s timeout, then the block is refused, reason 53); the
  committer sleeps on the done words the same way (imp_pm_wait, 2 ms
  timeouts, the dead-worker check every 256 looks) and, while it waits,
  pre-faults the state tables' pages the pool's fork shares (st_pop_arm in
  vpx_stop, st_q_step / st_pop_step), which is most of its wait's CPU
  (madvise copying COW pages, perf), work pm_apply would otherwise fault on.
- **Receipts in the workers.** Every worker knows every record after the
  barrier, so it sums the block's gas in order and encodes its own
  transactions' whole receipts, cumulative gas included (pm_wrcpt, pm_renc):
  no patch step. The committer writes each transaction's receipt type into
  the shared receipts table when it posts the build (pm_ty, tagged with the
  build's merge generation), so the workers write the type byte too.
- **Receipts root in worker 0.** Once every done word is in, worker 0 puts
  all n receipts in its own receipts trie (keys rlp(k), as
  imp_receipt_put), takes its root and ors the records' blooms into the
  block's bloom (pm_wroot), while the committer applies the merged lists. The
  committer checks at pm_plan that every receipt is the workers' for this
  generation with the cumulative gas of the records in order (pm_rplan);
  then imp_receipt_put does nothing per transaction (pm_rskip) and pm_end
  takes worker 0's root and bloom (pm_rwait, pm_rtake). A cut build, or a
  root worker 0 could not give, puts the kept prefix's workers' receipts in
  the committer's trie instead (pm_rput), so the result is the serial one
  either way. Forked builds (TL_WARM_BUILD=0) have no types and keep the
  committer's trie (pm_rroot=0 in the summary).
- **New slots' trie keys.** A slot that was zero at block start gets its
  keccak'd trie key in the worker (PM_F_HS); pm_apply hands it to
  bk_state_sstore (state_hslot_set): 2 of the 2.2 keys per transaction here.
- Paid for in legacy lines: imp_px_forker, imp_px_us and imp_px_clkc became
  checked (@total), the wait loops are the only new legacy code.

Measured (Nov 26, wip/w5-par before the rebase, TL_SYMS builds; the Hand's
cgroup has a 4-CPU quota shared with the other agents' builds, throttled in
46% of periods: timings are direction only). Input ~/w5/bb/in-e0aa528fb4d2:
48,000 0x76 expiring-nonce pathUSD transfers from 1,000 accounts, 4,000 a
block, nb 500 4000 0 0 0 0 0 1 0.

| committer, us/tx (TL_PAR_TIME=2: thread CPU) | TL_PAR=4 warm, trusted commit | TL_PAR=4 warm, merge |
|---|---|---|
| the transaction loop less its waits (par_ser_us), the per-record commit (par_commit_us 4.4) in it | 6.5 | 0.63 (= pm_loop_us) |
| pm_plan (with pm_rplan) | - | 0.09 |
| pm_apply + taking worker 0's root (pm_apply_us) | - | 1.26 |
| **committer total** | **6.5, plus px_bw_flush after it (section 1: ~3)** | **1.98** |

perf on the committer (cpu-clock, 4 kHz) before and after moving the
receipts root: trie_root went from 9.5% of imp_execute1's samples (220
samples, 1.15 us/tx) and imp_receipt_put 5.7% (0.69 us/tx) to none of
either; pm_end (pm_apply: st_probe 67% of it, the slot table's misses for
the two new slots a transaction makes) is 1.3 us/tx of CPU.

Wall clock, exec-minus-root us/tx over blocks 2-12, three interleaved rounds
(sh ~/w5/ab.sh, load 4.1-5.4): serial 24.3 / 24.3 / 23.4; warm trusted
40.5 / 44.0 / 42.9; warm merge 43.5 / 49.3 / 42.6 (before the receipts root
moved: 43.7 / 47.0 / 41.4). So on this Hand neither parallel build beats
serial, and the merge is level with the trusted commit: the block waits on
the workers, not the committer. pm_wait_us is 47 us/tx of wall time while
the workers' run is 50 us/tx of CPU (par_wx 2,412 ms for 48,000; each worker
645 ms for its 12,000 transactions): four workers get about one CPU between
them under the quota, and a worker's transaction still costs 2x a serial
one (forked-state misses in st_probe and hd_mc_get, recording, the
mirror's st_snew faults when the next block's state is applied in every
worker). The committer now leaves ~2 us/tx on the critical path behind
them, so the wall-clock win needs the workers' cores and per-tx cost, not
more committer work: on a quiet 8-core box W workers at 50 us/tx bound the
block at 50/W + 2 us/tx.

Left: pm_apply's slot-table misses (a prefetch pass over the merged lists,
or the engine's resident record table that owns each key, ENGINE section 3);
overlap of block N's apply with N+1's workers (they need N's lists in their
state, as the mirror does); and the workers' 2x per-transaction penalty.

Bench box (the parent's run, m4-metal-large EPYC 9254, nb pinned to cores
0-7 with taskset, the same 48k input, exec-minus-root us/tx over blocks
2-11, three interleaved rounds, wip/w5-par at d336679d):

| build | round 1 | round 2 | round 3 |
|---|---|---|---|
| serial | 7.92 | 7.87 | 7.85 |
| TL_PAR=4 TL_WARM_BUILD=1 (trusted commit) | 6.86 | 7.21 | 7.88 |
| TL_PAR=4 TL_WARM_BUILD=1 TL_PAR_MERGE=1 | 9.23 | 7.85 | 7.82 |
| TL_PAR=6 TL_WARM_BUILD=1 TL_PAR_MERGE=1 | 6.04 | 6.07 | 6.04 |

So with cores the merge on six warm workers beats this branch's serial by
23%, but main's serial with the landed fast lanes (9c378514: the lanes run
when px_rec == 0) is 5.44 us/tx, and the workers record (px_rec == 1), so
they take the generic handler: the parallel build runs each transaction at
the generic path's cost twice over (the workers' 2x on top of the lanes'
gain). What it takes to beat 5.44:

1. The lanes in the workers: handler_ft's expiring-nonce, fee and TIP-20
   transfer lanes emit the records they imply (the reads with their values
   and needs, the delta-window writes, the ring pointer read and write) or,
   better, the fold entries pm_wbuild makes from them (key, value, delta,
   need, flags), so a worker neither falls back nor walks a record. With
   the lane's per-transaction cost (serial 5.44 minus the committer's
   share) and W workers the block is bounded by about lane/W + 2.
2. The workers' own penalty: hd_mc_get and st_probe misses on the forked
   state, and the mirror's st_snew faults in every worker each block
   (section 9 above); per-key fold work (pm_put, keccak of new slots) is
   another ~8% of a worker.
3. The committer's last ~2 us/tx: pm_apply's slot-table misses for the two
   new slots per transaction, then overlap of block N's apply with N+1.

Checks (wip/w5-par rebased onto main f0e939cc, the fast lanes included):
scripts/bootstrap.sh ok (seed/tlc == stage1 == stage2); scripts/scorecard.sh
--check ok (hand_written_lines 43371 -> 43364, lowered in docs/scorecard.txt;
no new @trusted); scripts/meter.sh --check ok (checked 50.7%);
tests/node/par/merge.sh with CHECK=1 ok (every block merged at TL_PAR=2 and
3, the chain the serial one's, the canary refused every block, the merged
chain imported with all_ok=1); GROUP=val_full scripts/test.sh: 6 passed
(val_full, par, build_bench, ft, synth, syms). On the 48k input, serial,
TL_PAR=3/4 warm merged and TL_PAR=2/3 forked merged builds print the same
chain (01591efe...), pm_blocks=11 pm_fall=0, pm_rroot=11 warm and 0 forked.
An earlier val_full run failed build_bench's cold scenario (1 tx a block
under its 20 ms build budget at load 6); rerun alone it built 3,579 txs
against main's 3,556, and the whole group then passed.

## 10. Phase 3: the lanes in the workers, warm worker caches, pm_apply prefetch

Branch wip/w5-par2 (main f672a374 plus this work). Every number below is
instructions:u per transaction of the 48k input (~/w5/bb/in-e0aa528fb4d2,
nb 500 4000 0 0 0 0 0 1 0), sampled with perf record -e instructions:u
-c 100000 -g and split by process and call stack, TL_PAR=4
TL_WARM_BUILD=1 TL_PAR_MERGE=1; "workers" is the sum over the workers
(each transaction runs on one), so it reads as a worker's cost per
transaction. Serial on the same build: imp_execute1 107.0k, the state root
21.7k of it, hd_aa 52.4k.

| step | workers | hd_aa | pm_wbuild | mirror (ovl_load) |
|---|---|---|---|---|
| phase 2 rebased on main (the lanes fall back, px_rec 1) | 346.1k | 189.1k | 35.2k | 20.9k |
| 1. the lanes record (handler_ft.tl) | 305.7k | 148.9k | 35.2k | 20.9k |
| 2. warm worker caches (exec/tempo.tl px_warm), writes still to the node | 289.8k | 132.9k | 35.3k | 20.9k |
| 3. writes kept in the cache only (px_div), no record hints, no trie keys in the workers (st_hlazy), the lanes' entry caches | 237.1k | 110.2k | 35.3k | 7.1k |
| 4. one-copy slot reads, batched new-slot trie keys, a flag memo, no fast-commit index | 226.9k | 109.4k | 28.8k | 7.1k |

The committer stays at ~6k a transaction outside the root (pm_end 3.1k,
pm_tx 0.4-0.5k); its cost is cache misses, not instructions. 5.
(state_sprefetch) cut pm_apply's thread CPU on the Hand from 1.60 to 1.31
us/tx (three runs each, 73.9-80.1 ms against 59.0-70.8 ms for 48,000
transactions).

What each step does, and why the block is still the serial one:

1. **The lanes record** (node/handler_ft.tl). hd_ftf_resolve, hd_ftf_pre,
   hd_ftf_post and hd_ftt_call no longer refuse px_rec; they name the
   windows the generic code names, with the same values: the payer's
   balance is a delta window (px_fee 2 around its lookup, px_dcheck
   against max_fee, px_dval of every value it takes, px_dfail on an
   underflow), the fee manager's balance and collected_fees are fee windows
   (px_fee 1 around their lookups), the transfer's from and to balances
   are delta windows (px_fee 2 around their lookups, px_dval of each read
   and written value, px_fee_amt of the amount), and every other slot is
   looked up outside a window, so it is read exactly. Every lookup still
   goes through hd_ent (or, step 3, records what hd_ent would), so the
   record holds every read with its value; the classification is the
   recorder's own (px_end), so need stays "the least value with identical
   behaviour, zero-ness included" (a value that reaches zero leaves the
   slot exact). The lanes still refuse before any write when a
   precondition fails, and the generic code then runs with its own
   windows; a lane's touches before it refused are only ever window
   touches of slots it names, or exact ones.
2. **Warm worker caches** (exec/tempo.tl px_warm, set by pm_init with
   TL_PAR_MERGE=1; exec_par_run). A sender-affinity worker no longer
   empties exec's cache before each transaction, only at its block's first
   (exec_par_keep). A record must still hold every node read the
   transaction would make on an emptied cache, with the value it would read
   from the block's state plus this worker's earlier transactions: the
   first find of a cached slot in a transaction records the slot's read
   with the cached value (px_shit from tp_hit_slot_pre), the first find of
   a cached account replays the reads its load recorded (tp_miss_acct
   copies them, px_asave; tp_hit_acct replays them, px_ahit), and an
   account written back since has no copy and makes the record unusable
   (px_adrop, px_bad). A transaction changes an entry only after finding
   it, so the cached value is its start value. The ring pointer a
   TL_PAR_XPTR worker guesses in its node state is read again into the
   cache before each transaction (px_xfix). So every record is the one the
   emptied-cache worker would have written, and pm_wbuild and the
   per-record commit read them as before.
3. **Writes stay in the cache** (px_div 1 in warm mode: the worker's node
   state stays the block's, the cache holds this worker's view, a failed
   transaction is undone there by its journal as serially); record hints
   are skipped (the merged committer walks no record); vpx workers make no
   trie keys for new slots (st_hlazy: they take no root); the lanes' entry
   caches (hd_ftc, hd_fts) work under recording, each hit recording what
   hd_ent's lookup would (px_ahit, px_shit, under the caller's window).
4. px_r_slot builds its 160-byte entry in one buffer and copies it once;
   pm_wslot's new-slot trie keys are hashed 64 at a time (keccak256_many,
   the same digests); pm_wflag skips an account key whose flags its
   worker already set this block (a memo checked against the entry);
   exec_par_index is skipped in warm mode.
5. pm_apply prefetches, 16 writes ahead, the committer's slots-table cell
   where each slot write's probe starts, and 8 ahead the record in it
   (store/state.tl bk_state_sprefetch, @total; the account record from
   state_hint_find). Prefetches change nothing.

Checks: the printed chains of both inputs (the 48k expiring transfers and
a TXG=1 one) are byte-identical to the serial build's for TL_PAR=3 forked
merged, TL_PAR=4 warm merged, TL_PAR=2 warm trusted, and the ring canary
(TL_PAR_CANARY=5) refuses every block forked and warm (pm_why 52) and
still gives the serial chain. tests/node/par/merge.sh now also runs the
warm merged builds and the warm canary.

Hand wall clock (exec-minus-root, blocks 2-11, the 4-CPU quota shared with
other agents, direction only): serial 9.2-9.4; TL_PAR=4 warm merged
20.7-23.2 before, 10.6-14.6 after.

Where a worker's 227k goes now (per transaction, summed over workers):
hd_aa 109k (the lanes 70k, the write-back 14k, recording 20k), pm_wbuild
29k, imp_px_bloom 10.5k (bloom and receipt bytes), worker 0's receipts
root 10.4k (on one worker), per-block work every worker does for every
transaction of the block (decoding 4.8k, imp_px_lanes 1.7k, the mirror
1.8k each), keccak of replay hashes and seen slots not batched (8k), ring
slots hashed 64 ahead but used every W-th (~W per transaction).

Left, in order of size:

1. The record protocol. A worker records every exact read again in every
   transaction (the token's currency, paused, policy words, the registry
   binding, validator_tokens, the same accounts): ~15 of a transfer's ~25
   records, and pm_wbuild folds each. Recording a key once per worker
   block is sound for the merge (the fold keeps only flags and the first
   value) but not for the per-record commit a refused or cut merged block
   falls back to; with that fallback replaced by serial re-execution on
   the committer (which the merged builder's per-record commit, ~12 us/tx,
   is slower than anyway) both the records and their walk shrink to the
   window and written keys: an estimated 40-60k a transaction.
2. Hashing ahead in the workers (hd_ftk_block runs only where px is 0):
   the worker's own transactions' replay hashes and seen slots eight at
   once, and its own ring pointers rather than 64 consecutive ones.
3. The committer: the transaction loop still reads each record's header,
   status, gas and logs and the tx's metadata (pm_loop 0.57-0.74 us/tx of
   thread CPU on the Hand); the gas sums and lanes could come from the
   workers (pm_rplan already checks the cumulative gas). Worker 0's
   receipts root (10.4k a transaction on one worker) becomes the
   committer's wait once pm_apply shrinks.
4. Per-block work every worker repeats for the whole block (decoding,
   lanes, mirror): a fixed ~10k per block transaction per worker.


## 11. Bench-box verdict: parallel building is dropped (Nov 27)

Measured on m4-metal-large a bench box (EPYC 9254, performance governor), the in-memory builder bench (scripts/node-build/bench.sh's nb), 48,000 0x76 transfers on expiring nonces and txgen's tip20 shape (TXG=1), 4,000 a block, blocks 2-11, execution minus roots, 5 interleaved rounds. This box runs about 1.56x slower than a bench box (main 43ccb6ef: 6.26 here against 4.00 there, the same input), so only same-box ratios count.

| build | expiring input | TXG=1 |
|---|---|---|
| serial, main 3153c7b8 | 6.19 ±0.03 | 6.59 ±0.04 us/tx |
| serial, the serial remainder cuts (wip/w5-r3) | 5.01 ±0.04 | 5.30 ±0.11 |
| TL_PAR=6 TL_WARM_BUILD=1 TL_PAR_MERGE=1, phase 3 on top of wip/w5-r3 (wip/w5-par3) | 6.04 ±0.09 | 6.22 ±0.23 |
| the same, TL_PAR=7 | 6.13 ±0.17 | 6.74 ±0.75 |

Every chain (blocks and receipts) is byte-identical across all of them. The merged build beats the serial build it started from (6.19 -> 6.04) but loses to the serial build with the same handler changes by about 20%.

Where the committer's time goes (perf cpu-clock 4 kHz on the committer process, TL_PAR=6, and TL_PAR_TIME=2's thread counters, per transaction on this box): imp_execute1 splits into waiting for the workers (imp_pm_wait, futex) 41.5%, pm_end/pm_apply 28.8%, the state root 24.2%, pm_plan 1.2%. In thread time: wait 6.6 us, pm_loop 2.47 (the receipt and status loop, par_ser_us), pm_apply 3.49, plan 0.08. pm_apply is 66% kernel: zero-fill faults on the store's new slot records (st_snew, two new seen/ring slots a transaction), then bk_state_sprefetch 8%, st_snew 11% self, st_probe 3%.

So no single change makes parallel beat serial: removing all of pm_apply's faults (~2.3 us/tx) leaves a committer of ~3.7 us/tx before it waits for the workers, and the workers (227k instructions a transaction against 85k serially, section 10) bound the block at ~6 us/tx with 6 workers. Per the engine lead's order (item 5), parallel building stops here. The code stays on wip/w5-par3 (and wip/w5-par2, wip/w5-par) behind TL_PAR_MERGE=1; nothing of it is on main.

What carries over to the serial path: the store's new-record faults (st_snew) are the same cost in serial execution and under disk3 (v3t_sfind's faults on new seen/ring records); prefaulting or keeping those records resident helps both.
