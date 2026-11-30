# disk3 under load: where the validator's time goes (2026-11-27)

Owner: W2 (engine swarm). Measured on main with r3 rooting disk3 by default
(5b9b57cf; tree cfcd784f = aa18a926 plus the F line's `fin_us` landed with this note), before tl0c's
strength reduction (eee822c5, 49356067). For W1, W3, W4 and W5: what to cut next, ranked.

Terms: disk3 is the layer-2 state backend over a resident record table (`v3t_*`) on datadir v2's
layers and WAL (`v2*`), docs/engine/disk3.md; r3 is W2's streaming state-root engine, forked workers
that root each block and hand v2's merges their bucket records, docs/engine/r3.md. The serial thread is
the validator process's one thread: it selects, executes, seals, votes and finalizes each block in turn.

**The cap is the validator's serial thread.** At ~17.3k tx/s it is on CPU 88% of the time and waits on
r3's root another 6%. At 50k and at 150k offered the node includes the same ~17.3k (the RPC holds
requests once the pool is full, so txgen's offered rate tracks what the node takes). The other
processes use 1.9 of the 8 node cores, so a faster serial thread is the only thing that raises the rate.

## Setup

Box m4-metal-large FRA, EPYC 9254, **4.15 GHz under load** (two FRA2 boxes that day were
firmware-capped at 2.9 GHz and were rejected), governor performance. `scripts/storage/stage100.sh`
prep, data and import for bloat10gf and bloat75gf, then `scripts/engine/loadprof/run.sh` per load:
`CPUS=0-7 MEM_CAP=24G COLD=1 DURATION=60 TXGEN_PIPES=4 TXGEN_CPUS=8-23,32-47` (txgen off the node's
cores and their SMT siblings 24-31), PROFILE=0. 150k runs add `TXGEN_SEND_ARGS="--max-pending 0"`.

| Run | Offered | Cold tx/s | Warm tx/s | cgroup peak |
|---|---|---|---|---|
| a50 | 50k | 17,301 | 17,110 | 22.95 GB |
| a150 | 150k, no pending cap | 17,326 | 17,404 | 23.07 GB |
| a50b | 50k | 17,146 | 17,185 | 23.17 GB |
| a150b (perf on the mempool process in cold) | 150k, no pending cap | 17,370 | 16,884 | 23.21 GB |
| p50 (perf on the serial thread in cold) | 50k | 17,390 | 15,711 | 22.93 GB |
| m10b (cgroup memory.stat sampled) | 50k | 17,506 | 17,075 | 23.26 GB |
| m75 / m75b (bloat75gf) | 50k | 15,831 / 15,706 | 15,696 / 15,478 | 25.77 GB (the cap) |
| m100 (bloat100gf, memory.stat sampled) | 50k | 15,453 | 15,223 | 25.77 GB (the cap) |

Medians at 10 GiB over the four runs without perf (a50, a150, a50b, m10b): **cold 17,314, warm 17,147
tx/s**. Each tx/s figure is scripts/storage/load.sh's (cold: the first 60 s phase on a node whose page
cache was dropped; warm: the next 60 s on the same node). The per-transaction figures below count only
the busy blocks (100 or more transactions) in the node log, which leaves out each phase's ramp. Over
those blocks the node included ~17.9k per second, ~5,300 transactions per block. The node log's P line
(one per proposed block) and F line (one per finalized block) carry the stage timers. Perf at 499 Hz without
callchains on the serial thread cost nothing measurable in cold (17,390 against 17,146-17,370).

## The serial thread, per transaction (cold, 10 GiB, mean of 4 runs)

Wall time per included transaction is **55.9 us**. The thread is on CPU for **49.3 us** of it (88%).
Stage times come from the P and F lines (node/val_glue.tl):

| Stage | us/tx | ms/block | What it is |
|---|---|---|---|
| Selection `s` | 9.8 | 52 | classification 3.1 (`cls_us`), the lane merge 6.4 (`merge_us`) |
| Execution `x` less the root | 17.6 | 93 | the transactions |
| Root (`root_us`) | 4.5 | 24 | wall time to r3's root: off CPU for 3.6 of it, waiting for r3's workers (`r3_wait_p3`) |
| Seal | 7.5 | 40 | the block's writes staged into v2 and disk3, receipts and transactions roots |
| Finalize (`fin_us`, new) | 5.3 | 28 | `vg_commit`: the store's finalization of the block |
| Broadcast | 0.6 | 3 | |
| Cadence wait (`pace_ms`) | 4.0 | 21 | idle |
| The rest | 6.5 | 35 | consensus, mempool polls, preclassification, v2 work after the commit (below) |

On-CPU samples assigned to the stage running at their time (`stages.py`: p50's cold phase, 17,922
samples on the wall clock). Shares are of the thread's CPU; us/tx = share x 49.2.

| Area | Share | us/tx | Largest functions |
|---|---|---|---|
| **Store, all of it** | **38.2%** | **18.8** | |
| v2 layers, staging, finalization (`v2*`) | 20.4% | 10.0 | v2l_scmp 4.3, v2f_find 2.7, v2_put_slot_h 1.5, v2q_find 1.5, v2_abort 1.2, v2lu_slo 1.0 |
| disk3 record table (`v3t_*`) | 12.0% | 5.9 | v3t_sfind 6.8 |
| disk3 glue, provider, pages (`d3*`, `v3p_*`, `pf_*`) | 5.8% | 2.9 | d3h_answer1 1.6, v3p_lw_max 0.9 |
| **Generated code (the keccak JIT)** | **17.6%** | **8.7** | |
| Kernel | 7.2% | 3.5 | ~1.3 minor faults per transaction (1.35-1.46M a minute), no major |
| Execution: handler, driver, TIP-20, exec state cache, journal | 14.7% | 7.2 | sx_slookup 1.9, hd_mc_get 1.7, hd_ftt_call 0.7 |
| Codec (decode, encode, rlp) | 8.7% | 4.3 | dec_struct 1.9, dec_field 1.2 |
| Selection and mempool (`pr_`, `mp_`) | 4.1% | 2.0 | pr_close 0.9 |
| Trie, bloom, network, r3 on the thread, the rest | 9.5% | 4.7 | |

By stage:

- **Execution** (39% of CPU, 19.2 us): store reads 5.7 us (v3t_sfind 2.1, d3h_answer1 0.7, v2q_find
  0.6), handler and driver 6.3, keccak 2.6, kernel 1.5. The fast lanes (`hd_ft*`) take 0.7 us and
  the nonce mark (`hd_ftn_mark`) 0.1: lanes and nonces are no longer the cost.
- **Selection** (19%, 9.3 us): keccak 3.2 (each selected transaction hashed again), codec 1.9, v2 0.9,
  `pr_` 0.8.
- **After the commit, outside the timed stages** (16.6%, 8.2 us): v2 3.8. That is the bucket records
  handed from r3 to v2's merges (v2f_find, v2f_put, v2f_take: 1.5 us) and layer lookups (v2l_scmp 1.1).
- **Seal** (14.9%, 7.3 us): staging the writes 3.8 (v2_put_slot_h 0.7, v3t_sfind 0.9, v3p_lw_max 0.4,
  v2_rsort 0.3), keccak 1.1, roots (`mpt_`) 0.5.
- **Finalize** (10.5%, 5.2 us): v2 2.2 (v2l_scmp 0.7, v2_abort 0.4), keccak 0.7, bloom 0.4.

## Every process, per transaction (a150 cold; the other runs agree within a few %)

| Process | us/tx | Cores | Waits in |
|---|---|---|---|
| Validator (serial thread) | 49.3 | 0.89 | np_poll, r3_wait_p3 |
| Mempool process (node/spv.tl) | 32.6 | 0.59 | spv_child, rh_serve |
| 4 RPC front workers | 48.8 (28.1, 7.6, 6.8, 6.2) | 0.88 | fw_loop (epoll) |
| 4 r3 workers | 20.5 (5.0-5.2 each) | 0.36 | r3_wmain (futex) |
| 4 recovery workers (2 validator's, 2 mempool's) | 2.8 | 0.05 | rcw_worker |
| Metrics, WAL syncer, 7 forked readers | 0.1 | 0 | vh_serve, v2wd_syncer_loop, v2r_serve |
| **Node** | **154.1** | **2.77 of 8** | |

- **Mempool process** (perf, 40 s of a150b cold): admission's state reads about 27% (v3p_rdpages 5.5,
  v2lu_slo 5.5, pf_page_ok 5.2, v2l_scmp 4.5, v3t_rd_s 4.5, v2x_find 2.1), JSON encoding about 14%
  (rj_hex 6.6, rj_raw 3.1, rj_lit 2.1, rpc_receipt_json 0.8), kernel 12%, generated code 9.8%. One
  process: at 32.6 us/tx it saturates near 30k tx/s (est.).
- **Front workers**: HTTP parsing and holding (fw_hline, fw_parse, fw_hold: 20-60% each), kernel
  25-33%, and in the busiest one generated code (sender recovery) 29%. One of the four does 58% of
  the front's work.
- **r3 workers**: 20.5 us/tx of CPU off the thread. The thread still waits on the root for 24 ms a
  block.

## The top three costs

1. **Store work on the serial thread: 18.8 us of its 49.3 us/tx (38%).** v2's layers account for 10.0
   of it, spread over every stage: union lookups (v2l_scmp, v2lu_*), staging the block's writes in seal
   (v2_put_slot_h, v2_rsort), dropping staged writes at finalize (v2_abort), and the bucket records handed
   to v2's merges after each commit (v2f_*, 1.5). disk3's record table is 5.9, almost all v3t_sfind.
   Owners: W1 (v3t, d3, staging) and W2 (v2f handoff, v2 staging).
2. **Keccak on the serial thread: 8.7 us/tx (18%).** Selection 3.2 (hashing selected transactions
   again), execution 2.6, seal 1.1, after the commit 1.0, finalize 0.7.
3. **Intake off the serial thread: 81 us/tx of CPU.** The mempool process alone is 32.6 on one core,
   which makes it the next cap near 30k tx/s (est.). The front workers add 48.8, unevenly spread.
   At 93k tx/s intake alone would need ~7.6 cores. Owner: W4 (selection and admission).

Then the thread's waits: r3's root 3.6 us/tx (24 ms a block, W2) and the cadence 4.0.

**What 10x needs.** About 93k tx/s means 10.7 us of serial wall time per transaction, against 55.9
now. Selection, seal, finalize and the rest (consensus, polls, the post-commit v2 work) together hold 29.1 us/tx of that wall time.
Moving them off the thread (W3's pipeline) is the biggest single lever: execution alone (22.1 us/tx
with the root) would allow ~45k. Store and keccak cuts inside execution (8.3 us/tx) are the next.

## Memory (MEM_CAP=24G)

cgroup memory.stat sampled every second through a load (m10b, m75b, m100). Hard memory is anon + shmem
+ kernel: it cannot be reclaimed without swap. The rest is the page cache, which fills to the cap. The
cap, MEM_CAP=24G, is 24 GiB = 25.77 GB.

| Dataset | Hard peak | anon | shmem | cgroup peak | Cold tx/s |
|---|---|---|---|---|---|
| bloat10gf | 15.0 GB | 10.2 | 4.35 | 23.3 GB | 17,506 |
| bloat75gf | 17.9 GB | 13.2 | 4.25 | 25.77 GB (= 24 GiB, the cap; no OOM) | 15,706 |
| bloat100gf | 19.1 GB | 14.4 | 4.25 | 25.77 GB (the cap; no OOM) | 15,453 (warm 15,223) |

- **100 GiB fits MEM_CAP=24G**: 19.1 GB of hard memory, no OOM, cold 15,453 tx/s (-11% against 10
  GiB). The page cache gets what is left, ~6.7 GB.
- r3 does not make the 10 GiB run tight. The r3-vs-v2 A/B's cgroup peaks, 18.4 GB with r3 against 12.0
  GB with v2's roots (docs/engine/r3.md), are mostly page cache. Hard memory grows ~0.045 GB per GiB of state (anon 10.2 -> 13.2 -> 14.4 GB at 10,
  75 and 100 GiB; r3's resident tries are 2.3 -> 3.0 GB of RSS per worker from 10 to 75); shmem stays
  flat. At that slope hard memory alone reaches the cap near 250 GiB (est.).
- At 75 GiB the page cache is squeezed to ~7.9 GB, and cold falls 9% (finalize 5.3 -> 8.3 us/tx, root
  4.5 -> 6.0).

## Reproduce

```
# box: stage100.sh prep; DS=bloat10gf SIZE_MIB=10240 stage100.sh data; GROUP=imp10 ... import tempolang@disk3
export SD=/data/storage TL_FRONT_DISK3=<bundle> CPUS=0-7 MEM_CAP=24G COLD=1 DURATION=60 PROFILE=0 \
  TXGEN_PIPES=4 TXGEN_CPUS=8-23,32-47 TXGEN_TEMPO_BIN=... TXGEN_BENCH_BIN=...
sudo -E sh scripts/engine/loadprof/run.sh a50 bloat10gf 50000           # /proc only
sudo -E sh scripts/engine/loadprof/run.sh p50 bloat10gf 50000 1         # plus perf on the serial thread
sudo -E sh scripts/engine/loadprof/run.sh a150 bloat10gf 150000 0 "--max-pending 0"
# the validator's symbols: build it with KEEP_SRC=<all.tl> (scripts/node-devnet/build-validator.sh), then
sed 's|^[[:space:]]*//.*$||' <all.tl> | seed/tlc build0 syms > val.syms
python3 scripts/engine/loadprof/breakdown.py $SD/results a50 <node log> val.syms     # per phase JSON
sudo python3 scripts/engine/loadprof/stages.py val.syms $SD/results/p50.perf.data <node log> 0
```

The node log is `$SD/logs/load-tempolang-<ds>-<ts>.log`, one for each load. `psamp.py` reads only
/proc. Every second it takes each node thread's state, CPU, faults and syscall line (the blocked
syscall's user pc names the process's role). Every 10 ms it takes the serial thread's state, wait
channel and syscall.

## W2's first cuts (2026-11-27, later)

Same box shape (m4-metal-large FRA, EPYC 9254 at 4.15 GHz under load), bloat10gf, CPUS=0-7, TXGEN_PIPES=4,
50k offered, 60 s phases. A is main c8d669e1 plus the r3 timing line below (no behaviour change). F is A
plus the three changes below.

| Run | Cold tx/s | Warm tx/s |
|---|---|---|
| A1 / A4 | 17,154 / 17,451 | 17,389 / 17,275 |
| F1 / F2 | **19,115 / 19,176** | **18,876 / 19,151** |

F is **+11% cold, +9.6% warm** (means of two). Per transaction on the serial thread (P and F lines, busy
blocks of run 1): classification 3.37 -> 0.42 us, selection 10.06 -> 6.92 us, build 40.0 -> 36.3 us; blocks
grow from 5,679 to 6,106 transactions.

1. **The recovery workers classify 0x76 transactions** (node/propose.tl `rcw_cls` over `pr_cls_nonce`, which
   the thread's `pr_classify` shares). Before, a worker
   classified only other types, and a 0x76 entry whose sender the cache held (all of them under load: the
   mempool process recovers senders) was not posted at all. So the thread built a one-transaction block,
   decoded it (hashing its header, `imp_seal`), re-encoded the transaction and hashed its signing payload
   twice (`tx_sighash`'s digest is overwritten unread), every arrival. The worker now does it once off the
   thread: validity window, nonce check with the replay hash (one keccak) or 2D nonce key, fee class and
   payer; where the thread still classifies, it hashes the payload once too. Keychain signatures (`pr_key_class` reads state), fee payer signatures, and senders still queued
   for the worker's batched recovery stay on the thread. Two bugs the first version had were caught by
   tests/node/val_full's byte-for-byte selection check with two workers: a sender queued for the batch
   (`srq_arm`) is not in the job yet; and the fee payer's own recovery would have joined that batch.
   F ran the worker code as its own function; the landed code moves the shared part into
   `pr_cls_nonce` (the same work on the workers, one keccak fewer where the thread still classifies)
   so that node/propose.tl, a `@legacy` file, adds no hand-written lines (scripts/scorecard.sh).
2. **v2's bucket-record handoff kills fewer keys** (store/v2_root.tl `v2f_ps_*`, v2_merge.tl
   `v2g_bk_final`). At each finalization, a bucket the layer touched whose record is pending is replaced at
   the flush anyway, so only keys without a pending record are killed. A bucket's run of slots is killed
   once, and the flush prefetches the index and entry 16 and 8 records ahead. Finalize per busy block:
   29.9 -> 27.6 ms (C, the kill skip alone; the prefetch came after the box runs).
3. **r3's root timings** (`TL_D3_R3_STATS=N`: an `r3:` line every N roots with the parent's wait and
   close-to-root ms and every worker's phase-1, barrier, phase-2, fold, apply, hash-ahead, CPU and record
   counters). **r3's own wait is 7-8.6 ms a block, not the 24 ms of `root_us`**: `root_us` also holds the
   receipts and transactions trie roots on the thread (`trie_root`, ~2% of the thread's CPU, ~5.5 ms a
   block). About 10 ms of it is still unattributed. A close's phase 1 takes ~5.7 ms on the slowest worker
   and the barrier ~1.5-3 ms (worker imbalance); there are ~24k records a close.

Also: **a forked copy of the producer can publish into r3's rings.** With the first version's bad
classification, a perf write-watchpoint on the four ring heads caught two short-lived children of the
validator writing them (20 of 450k writes) before the node hung: a worker's tail went past the published
head, the worker spun, and the thread waited on the root forever. Workers now stop with R3_E_SEQ (the
node exits 74) instead. Which child it was is not found yet: it did not happen in 3 runs of F (1,700+
blocks). Every process forked after r3 starts shares its mapping and its producer state, so a child that
executes a block streams into r3.

Where the serial thread's keccak went in A (perf -g, 40 s cold; shares of the thread's CPU; the JIT 17.7%):

| Caller | Share |
|---|---|
| Classification: the one-tx block's header (`imp_seal`) 2.3, signing payload and replay hash 1.7 | 4.0 (moved to the workers in F) |
| The store's hashed slot keys: nonce ring and seen slots (`d3h_*`) 2.5, `v3t_shs` for r3's stream 1.8, prefetch side slots 1.0, `v2_slot` 0.2 | 5.5 |
| Receipts and transactions roots (`mpt_root`) | 1.0 |
| Mapping slots (`hd_mc_get` misses) 0.5, seen slot 0.5, `hd_ftk_block` 0.3, mempool hashes 0.2 | 1.5 |
| No caller frame | 5.3 |

Next: the hashed slot keys (5.5%). Each ring and seen slot's `keccak(slot)` is hashed one at a time
where execution already hashes those slots 8-way (`hd_ftk_run`). Then the 10 ms of `root_us` that is not
r3, and overlapping r3's close with the receipts root.


## The slot keys and r3's warm-up (2026-11-27, evening)

Same box shape and method as the section above. Main is dc22a16f, which
includes W1's nonce feeder (f75f488e: ring and seen entries made resident,
their keccaks computed in the builder process, between blocks).

- **The store's slot keys hashed 8-way** (a table of hashed slot keys filled
  by the handler's batches and a d3h window; d3_slot hashing a miss's slot
  once). Not landed.
  - Against the older main 212f80e9 it was +5.2% cold and +2.6% warm (N=4 vs
    N=5), and keccak fell from 13.6% to 8.7% of the serial thread.
  - On dc22a16f, after the feeder, it is neutral: cold 21,171 / 21,210 against
    21,110 / 21,430 / 21,483, and a build of 31.2 us/tx in both arms. The
    feeder already takes the ring and seen hashes off the thread.
- **The "missing ~10 ms" of root_us is r3's warm-up after a (re)start.** The
  first 20 blocks of each phase hold 51-60% of all root_us: 136-178 ms a
  block against 12-15. That is the cold start, plus the TL_D3_R3_EPOCH=256
  restart in the idle gap before the warm phase. With the epoch off, the
  warm phase's first 20 blocks take 39-41 ms of root and the warm phase gains
  ~6%.
- **Landed: r3's warm-up** (docs/engine/r3.md "The warm-up"): cold 21,624 ->
  22,340 tx/s (+3.3%), warm 20,824 -> 22,296 (+7.1%), N=3 interleaved. The
  first 20 blocks' root falls from 138-149 ms to 40-45 ms a block. The open
  waits 2.36 s for the warm-up.


## Attach and finalize with the stager on (2026-11-27, night)

W5's stage profile in docs/engine/exec_iface.md (attach 12.3%, finalize 15.7%) was measured with
TL_D3_STX=0 (buildbench on the Hand; binaries and tests keep 0). Bundles run the stager by default
since 04433a8f, and with it v2's staging, keep, finalization and merges run in its process.

Measured on m4-metal-large FRA, EPYC 9254 at 4.15 GHz, bloat10gf, CPUS=0-7, 4 txgen pipes, 50k offered,
main 147db04c. Shares are perf -g on the serial thread, 40 s of cold:

| Config | Cold tx/s | Warm tx/s | Attach | Finalize (its v2 part) |
|---|---|---|---|---|
| pipelined, STX=0 | 19,129 / 20,402 | 17,656 / 17,559 | 18.0% (v2 staging, v2_keep_given) | 16.1% |
| pipelined, STX=1 | 20,874 / 21,561 / 20,430 | **13,907 / 12,053 / 11,687** | 4.6% (d3x_build) | 15.8% (view advance 5.8%, plus 4.7% lazily in d3_slot) |
| non-pipelined, STX=0 | 22,081 | 21,831 | | |
| non-pipelined, STX=1 (shipped) | 23,049 / 24,366 / 23,095 | 24,429 / 24,621 / 24,019 | 5.6% (d3x_build) | 12.8% (view advance 0.6%) |

The first row of each config ran with perf attached.

- **Shipped config:** finalize's 12.8% is mostly not v2.
  - The nonce feeder's inserts (d3hf_step) are 3.9%, and the record table's commit (d3_commit1) 1.7%.
  - v3t_ahead is 0.8%.
  - Node and mempool bookkeeping (vt_committed, decode, mp_seen, mp_txh) is ~4%.
  - The reader view's advance after the stager's adoptions is 0.6% at finalize and 2.1% in all.
- **Attach is d3x_build,** the stager's entry. 2.0% of the thread is shmem first-touch faults on its
  2 GiB ring. A 512 MiB ring populated at open was not decisive on the box (N=3: cold 23,115 -> 23,679
  median, warm 24,127 -> 23,461; wip/w2-stx-ring).
- **Pipelined + stager collapses in the warm phase** (W3 is looking). There the view advance is
  10.5% of the thread: each adoption reloads the index (v2_rd_load) and rebuilds the union over the
  layers finalized during the merge.
  - A carry-over of the union cannot help: the validator holds none of the new view's layers by then
    (wip/w2-union-carry, which the owner's v2l_drop could use).
  - The fix would be the stager publishing its own union with each view.


## 10 vs 75 GiB (d3scale, 2026-11-27, late night)

Data: m4-metal-large FRA, EPYC 9254 at 4.15 GHz, CPUS=0-7 MEM_CAP=24G COLD=1, TXGEN_PIPES=4, 50k
offered, 60 s phases, main ce3170ca, N=2, loadprof run.sh with perf on the serial thread (psamp's 1 s
snapshots of every process and 10 ms of the serial thread; the node logs' stats lines; symbols
m2b-val.syms). Results: 10 GiB cold 23,960 / 23,947, warm 23,356 / 23,684; 75 GiB cold 21,728 / 21,914,
warm 18,489 / 18,139 tx/s.

Nothing is saturated at 75 GiB: the serial thread idles more (np_poll 28% cold at 10 GiB, 31.5% cold and
40.4% warm at 75), the pool runs dry between blocks, and the RPC hold (pool past two blocks) engaged for
16.4 s of the 10 GiB cold phase and 16.2 s at 75 cold but **0.13 / 0.16 s in the last 24 / 30 s of the
75 GiB warm phase**: intake is the cap there, and the closed-loop sender turns each stall of the RPC into a lower
offered rate. Where intake goes (the mempool process admits every transaction before the RPC answers;
psamp's in-phase samples of its one thread, both runs):

| | 10 cold | 10 warm | 75 cold | 75 warm |
|---|---|---|---|---|
| running | 61-73% | 64-72% | 63% | 45-60% |
| d3x_pin_wait (waits for the stager's epoch) | 10-14% | 10-11% | 10-11% | 12-23% |
| pread of the store (v2d_read, D and R) | 0 | 0 | 0 | 10-20% |
| RPC polls over 200 ms (sum per phase, node log max_us) | 1.9-2.1 s | 2.2-3.4 s | 6.0-6.6 s | 4.7-5.8 s |
| longest RPC poll | 0.50 s | 0.45 s | 1.41 s | 1.77 s |

- **The long stalls are the stager's merge adoptions.** Every ~10 s the stager reaps a merge and adopts it
  (store/v2_merge.tl v2m_adopt: the whole index read again, every page it names marked, the free list
  rebuilt; then each reader reloads its index, store/v2.tl v2_rd_load). The stager spends 0.6-1.3 s of
  CPU and 110-160k minor faults on each at 75 GiB against 0.4-0.5 s and ~55k at 10 GiB, finalizes
  nothing meanwhile, and the mempool process's next pin waits in d3x_pin_wait for it: every intake stall
  over 0.5 s at 75 GiB falls within a second of an adoption (stalls at 21.7, 32.7, 42.6, 51.9, 61.9 s of
  the first run; the stager's adoption samples at 22.2, 33.3, 42.4, 51.4, 62.5 s).
- **The waits are a tax at 10 GiB too:** 10-14% of the mempool process's time, at every epoch it pins
  (it waits until the stager finalized the block the table just committed).
- **75 GiB warm adds reads from the device.** The warm phase signs from a fresh set of senders and pays
  random recipients; its merges (forked by the stager) run 2-10 s, 23% of it in D on v2d_read, and the
  mempool process's admission misses (one pread chain per transaction, before the answer) block 10-20%
  of its time. The 24G cgroup is at its cap at both sizes (25.77 GB peak, page cache included); over the
  75 GiB warm phase the mempool process grows 4.9 -> 6.9 GB and the validator 7.3 -> 8.1 GB.
- Not the cap: the front workers (75-81% S in epoll), the sender recovery workers (88-96% S), r3's
  workers (85-93% S on their futex), the serial thread's CPU per transaction (26.9 -> 27.7 us).

Cut (W1, behind TL_D3R_LAG, docs/engine/disk3.md 11): the mempool process pins the table's epoch without
waiting for the stager and answers misses from a view behind it under v3t_rd_lag_ok. Asks: W2, an
adoption that does not read the whole index again (only the chunks the merge rewrote, or the merge child
exporting them), and readers that take the new view's index the same way; W4, admission's read-ahead
(d3pf_admit, flushed after the slice validated today) issued before the slice validates, so
pl_validate's misses hit the page cache instead of a pread chain per transaction.

Startup (ce3170ca): ready went 2.43 -> 5.45 s with r3's warm-up, which the store's open waits for (2.15 s
at 75 GiB, "state_disk3: r3 warm-up done ms 2153"). The warm-up only reveals and hashes the Nonce
precompile's trie in r3's workers' idle time and never touches the root block, so nothing has to wait for
it: TL_D3_WARM_BG=1 posts it and goes on, and d3_idle logs "r3 warm-up done (background) ms N" once it is
done. Default unchanged until the box A/B: it keeps the warm-up's gain only if the warm-up ends before the
first loaded blocks, which the bench's idle gap after ready gives it.

## The serial thread at ~30k, shipped config (2026-11-28)

The shipped config is main 5a44c733: non-pipelined, stager on, admission prefetch off, one admission
process. Box m4-metal-large FRA, EPYC 9254 at 4.15 GHz, bloat10gf, CPUS=0-7, 4 txgen pipes, 150k
offered with --max-pending 0, 60 s phases. scripts/engine/loadprof covers both the /proc sampler and
perf on the validator thread (g1: perf -g at 499 Hz for 40 s; f1: without callchains on the wall
clock, for stages.py).

| Run | Offered cold | Included cold / warm |
|---|---|---|
| u1 | 66,932 | 29,217 / 31,598 |
| g1 (perf -g) | 66,660 | 29,828 / 31,324 |
| f1 (perf) | 66,382 | 29,894 / 30,966 |

Intake now outruns inclusion about twofold, so the serial thread is the cap.
- **Cold (u1, from the node's blocks):** about 10,000 transactions a block, every 329 ms. That is
  32.9 us of wall time per transaction, of which the thread is on CPU for 28.1 us (85.5%).
- **Off CPU:** waiting in np_poll 6.0%, on r3's root 5.6%, and on I/O 0.7%.
- **Warm:** 25.7 us/tx of CPU, 84% busy.

Per transaction, from the P and F lines (cold, u1):

| Stage | us/tx | ms/block |
|---|---|---|
| execution (incl. receipts and state root) | 17.5 | 175 |
| selection (lane merge 3.0, classify 0.5) | 3.9 | 39 |
| root (r3 wait + receipts/tx roots) | 2.8 | 28 |
| seal | 2.5 | 25 |
| finalize (fin_us) | 3.2 | 32 |
| cadence wait (pace_ms) | 2.7 | 27 |
| broadcast | 0.7 | 7 |

On-CPU shares of the thread (perf -g, g1, cold):

| Part | Share | Largest pieces |
|---|---|---|
| propose: execution | 51.9% | the handler's lanes 34.8 (expiring-nonce mark 14.1, TIP-20 6.9, fee lanes 5.1, logs 1.9), the write-back 8.2, receipts/tx roots (trie_root) 2.4 |
| propose: selection | 14.1% | pr_lstep 10.9: pr_seen 9.0 (the seen slot's store read 6.6, its keccak 2.3), classify 1.4 |
| finalize | 13.2% | record-table commit 8.1 (the nonce feeder's inserts d3hf_step 4.2, d3_commit1 1.9, the stager's view tick 1.1, v3t_ahead 1.0), vt_committed 1.5, decode 1.3, mempool 1.2, preclassify 0.7 |
| propose: seal | 7.9% | ovl_seal 4.9 (the stager's entry d3x_build), the block decoded again 1.2, rewind 1.1 |
| propose: other | 4.2% | pr_at_parent 1.1, ... |
| propose: build, other (roots, receipts) | 3.0% | |
| consensus | 2.9% | vote persistence (vd_flush -> cct_vote: bs_put, bs_sum) 2.5, BLS signing and verification 0.3 |
| intake pump (spv_pump) | 1.0% | |

By function across all stages:
- **v3t_sfind 14.0%,** the record table's probe:
  - execution's slot reads 4.8 and the write-back's 4.3;
  - the feeder's adopt 3.2;
  - pr_seen 2.1;
  - pr_fee_ok 0.5.
- **keccak 9.3%.**
- **Kernel 6.7%.**
- **sx_slookup 3.8%,** exec's state cache.
- **d3_slot misses:** d3h_answer 5.6% (pr_seen 3.8, execution 1.8). Reads of the stager's v2 view on
  the validator thread (sd2r_slot) are 4.3%, from execution's cold slot reads (tp_miss_slot) and the
  EIP-2935 write. They are back on the thread now that the admission prefetch is off.

**Top three costs on the serial thread:**
1. **Store lookups:**
   - d3_slot is 22.5% of the thread: the record-table probe 11.7, the nonce tables 5.6, the v2 view 4.3.
   - The feeder's inserts add 4.2% at finalize.
   - Most of it is the expiring-nonce mark (hd_ftn_ent -> hd_ent 11.8%) and TIP-20 balances.
   - Owner: W1 (store/v3_rt.tl, state_disk3*.tl).
2. **Selection's seen-slot check (pr_seen):** 9.0% of the thread, the same slot execution's nonce mark
   reads again. W4/W5's area.
3. **Finalize:** 13.2% in all, 8.1% of it the record table's commit and the feeder (W1). Consensus is
   2.9% and pacing 2.7 us/tx, so neither dominates: blocks already hold ~10k transactions, so fewer,
   larger blocks would only shave the per-block fixed costs (r3's wait 5.6%, the cadence wait).

## Warm-phase reads on the Hand (d3warm, 2026-11-28)

Question: does the warm phase read the device because its senders are fresh (load.sh's warm phase signs from
the next users slot and, WORKLOAD=hot, pays recipients drawn from the same slot), or for another reason? Hand,
bloat1gf, main d8465133 bundle, TXGEN_PIPES=1, LOAD_ACCOUNTS=1000, 5,000 offered (2.5k / 2.1k included), 40 s
phases, TL_V3_PF=3 (counters, no prefetch), N=1 per arm: ratios only. Per-process /proc/<pid>/io sampled
every 0.5 s (rchar: bytes read by system calls, page cache or not; read_bytes: from the device); "drop" runs
call POSIX_FADV_DONTNEED on every datadir file every second, a store far past its page cache as at 75 GiB.

- **Fresh keys are few.** The validator's execution reads from the store ("store a/s", d3_stat): 1,036 accounts /
  5,756 slots by the end of the cold phase, +1,000 / +5,847 in the warm phase (117,535 transactions): exactly
  the 1,000 fresh senders and their balance slots, 0.06 store reads a transaction, all in the first blocks.
  The mempool process: "rd lag=1 pins=262144 reads=260988 misses=3603". On the box (4 pipes x 1,000 fresh
  senders, ~1.2M transactions a phase) that is ~0.02 reads a transaction, ~100 B/tx if every one hit the
  device: an order below the 3.2 KB/tx the box reads warm.
- **The merges read the most** (drop, device read_bytes per included transaction, cold / warm): stager with its
  reaped merge children 6,156 / 5,203; validator 182 / 209; mempool process 146 / 86; each r3 worker 66-84 /
  53-65. Logical reads (rchar) of single merges: 0.4-6.3 KB per transaction of the phase. A merge rewrites
  every page its layers touched, and every expiring-nonce transaction writes seen[R] and deletes seen[old] at
  random hashed keys of the Nonce precompile's 3M-entry seen set: ~35k transactions a merge here touch a large
  share of its pages; at the box's ~240k a merge (32 blocks) nearly all of them, every merge (est.). So
  per-merge reads are about flat in K and per-transaction reads fall with it.
- **Merge CPU** (cached run): the merge children took 51 us per included transaction in the cold phase and 99
  in the warm one (one merge alone 55), against the validator process's 58 / 61: off the serial thread, but on
  the same cores and the same device as admission and execution.
- **TL_D3_MERGE_K=96** (drop, warm phase, N=1): one merge read ~0.42 GB against three merges' ~0.78 GB at the
  default 32.

So the warm deficit at 75 GiB is not the fresh keys: it is the merges' page reads (and the readers' full index
reloads at each adoption, store/v2.tl v2_rd_load) once the page cache no longer holds the seen set, which the
run's anon growth squeezes (cold 374 B/tx against warm 3.2 KB/tx on the box). Box arms: TL_D3_MERGE_K=96 (and
64) against 32; TL_V3_PF=4 (the block-begin batch alone, 7a6a80b0) against the default (disk3.md section
5). W2 asks: merges that do not rewrite every seen-set page each time (random-keyed churn: e.g. merge the
Nonce precompile's storage less often than the rest, or keep it in pages a merge rewrites only when full), and
adoptions and readers that take only the index chunks a merge rewrote.

## Every process at main 2bca3f18, 50k and 150k offered (2026-11-29)

The node's whole CPU against M2e's 131 / 141 us/tx (budget 80; Rust ~327). One clock-gated
m4-metal-large (EPYC 9254; one busy core 4,150 MHz, cores 0-7 4,054), disk3 at 2bca3f18,
bloat10gf, CPUS=0-7 MEM_CAP=24G COLD=1, scripts/engine/loadprof/run.sh (psamp.py's /proc
samples). 50k: TXGEN_PIPES=1 TXGEN_CPUS=8-15 LOAD_ACCOUNTS=2000, so no sender runs out of fee
token (M2e's 3-4% refusals were txgen's 1,000 accounts running dry: "insufficient funds", not the
hold). 150k: TXGEN_PIPES=4 TXGEN_CPUS=8-23 LOAD_ACCOUNTS=1250 --max-pending 0. Two loads at each
rate. In the first of each, perf -g of every node process for 15 s, 30 s after the RPC answered.

The node's cgroup CPU over the whole load (both phases, load.cpu_ms): **121.5 / 121.8 us/tx at
50k** (35.2-35.9k included tx/s), **131.7 / 134.0 at 150k** (37.1-38.2k). psamp.py's per-thread
deltas over the busy blocks give 97.6-99.8 us/tx: they miss the stager's short-lived apply
children (forked per batch, gone before the window's last sample) and the idle time between
phases. So the table takes each process's share from perf and scales it by the included rate at
that moment (35.4k at 50k, 38.0k at 150k): 116 and 112 us/tx in all, against the cgroup's 121.5 and 133.

| Process | 50k us/tx | 150k us/tx | Owner | What it spends it on (perf, self) |
|---|---|---|---|---|
| 4 RPC front workers (node/rpc_fw.tl) | **36.0** | 30.2 | W5 | sender recovery 50% at 50k (18 us: batches of 1-3 signatures), send path (kernel TCP) 23%, request parse 18%, staging (rfr_dispatch) 13% |
| Mempool process (node/spv.tl) | 25.1 | 21.7 | W4 (admission), W1 (its reads) | node_intake 86%: state reads (v3t_rd_a 8.6, v2l_scmp 7.8, d3r_afind 4.0, v3t_rd_s 3.3), decode 4.7, generated code 9.6; spv_replay 11% |
| Validator process (serial thread and its own threads) | 20.6 | 21.9 | W3 (stages), W1 (v3t), W5 (exec) | serial thread 17.5-20.6 us/tx, busy 66-79%: build 15.0 (execution with root 10.9, selection 2.1, lane merge 1.5, seal 1.3), finalize 1.5-2.5; v3t_sfind 4.4%, sx_slookup 2.7% |
| Stager and its apply children (node/state_disk3_stx.tl d3x_child) | 17.1 (6.7 + 10.4) | 19.0 (7.6 + 11.4) | W1 (stager), W2 (v2 staging) | d3x_apply 100%: kernel 17%, v2l_scmp 13, rlp_copy_s 11.6, pf_fs_addp 9.6, v2_put_slot_h 6.6, v2_abort 5.2, v2_rsort 3.2 |
| 2 validator recovery workers (node/propose.tl rcw_worker) | 7.5 | 7.5 | W4 | rcw_one 90%: generated code 37%, decode and re-encode of each transaction (dec_*, enc_*, pr_*) ~25% |
| 4 r3 workers (store/r3.tl r3_wmain) | 6.8 | 7.9 | W2 | r3_drain: generated code (keccak) 35%, r3_bk_sum 9, r3_bm_get 7.4, r3_bk_export 6.7 |
| Nonce feeder (node/state_disk3_hot.tl d3hf_feed) | 2.8 | 3.0 | W5 | |
| 2 mempool recovery workers, metrics, WAL syncer, readers | 0.4 | 0.3 | W4 / W2 | |
| **Node (perf)** | **116** | **112** | | 4.12 / 4.24 cores |

- The front workers are the largest item and W5's: 36 us/tx at 50k, half of it sender recovery.
  A batch of 1 or 2 signatures costs 26-28 us each on the 8-lane engine, a batch of 8 or more
  ~7 us each (crypto/drivers/ecrecover_batch_bench.tl on this box, one core: 1 27.6, 2 26.0,
  4 14.6, 8 7.4, 16 7.2, 64 7.0, 256 6.95 us). At 50k each worker loop queued a few, so recovery
  cost 18 us/tx there against 9.3 at 150k. Cut below (TL_FW_RQ_US).
- The rest of the front: the send path is ~8 us/tx at both rates (the kernel's TCP loopback into
  txgen's socket and the box's netfilter, which Rust pays too) and parsing 6-10 us/tx.
- The mempool process (25 us/tx, one core at ~0.9) and the stager with its apply children
  (17-19) come next, then the serial thread (~20).

### The cut: sender recovery in batches of eight (TL_FW_RQ_US)

A front worker's loop used to flush its queued recoveries every pass. Now it waits until eight
are queued, or until 500 us after the first one (node/rpc_fw.tl fw_flush_due, TL_FW_RQ_US; 0 is
the old behaviour). Until then it posts only the ring entries before the first one still waiting
(fw_post_to), so the validator never meets an entry whose sender is pending and recovers it
itself. With anything queued, epoll waits 1 ms at most. One bundle on the box above, arms by
env, rotated b a a b a b:

| Offered | Arm | front us/tx (psamp, cold / warm) | node cgroup us/tx | included cold / warm tx/s |
|---|---|---|---|---|
| 50k, N=3 | TL_FW_RQ_US=0 (as main) | 32.8 / 32.1, 33.3 / 32.9, 32.9 / 33.0 | 121.4, 121.6, 121.5 | 35,944 / 35,438, 35,557 / 35,926, 35,615 / 35,797 |
| 50k, N=3 | 500 us | 27.6 / 27.6, 27.6 / 27.4, 27.4 / 27.5 | 116.6, 116.6, 116.3 | 35,627 / 35,685, 35,255 / 35,633, 35,533 / 35,048 |
| 150k, N=1 | TL_FW_RQ_US=0 | 30.0 / 28.8 | 132.4 | 36,857 / 37,739 |
| 150k, N=1 | 500 us | 29.7 / 28.7 | 130.5 | 37,225 / 38,321 |

- At 50k the front workers drop 5.3 us/tx (-16%) and the node 5.1 (-4.2%), with no overlap
  between arms. Included tx/s doesn't move (50k is offer-bound at ~35.5k), and block p50 stays at
  279-289 ms.
- At 150k batches were already mostly full, so the change is neutral there.

## The validator's recovery workers and the mempool's store view (W4, 2026-11-29)

Per-process CPU: utime + stime of every node process over 10 s, 20 s into each load, divided by
the load's included tx/s (load_cold.tps); processes told apart by their perf -g stacks (rcw_worker,
spv_child, fw_child, r3_wmain, ...) or, without stacks, by their place in the process tree. One
clock-gated m4-metal-large per part (busy core 4,150 MHz; cores 0-7 4,024-4,074 under load),
bloat10gf, CPUS=0-7 MEM_CAP=24G COLD=1, 60 s cold phase, TXGEN_PIPES=4 TXGEN_CPUS=8-23
--max-pending 0. At both TPS=150000 and TPS=50000 txgen's four pipes offered ~34k (the node's
answers pace them), so the two rates measure the same regime.

Before (perf -g of every node process, 10 s at 499 Hz, 150k, main 2b95c793; perf adds ~15%):

- The validator's 2 recovery workers (8.8 us/tx): each job's transaction was decoded inside a
  one-transaction block (pr_block_decode: a whole header encoded around it) and vt_decode then
  sealed that header, re-encoding and hashing ~600 bytes (imp_seal 25.5%, the block's encoding
  11.6%, the header's decode most of the rest of vt_decode's 40%); rcw_cls 25%, the batch's
  recovery 6% (senders the cache did not hold).
- The mempool process (26.1 us/tx): 13% moving its store view at every pin (d3r_pin, d3r_lag_view,
  v2e_advance_lim, v2l_view_set): v2lu_add merges each new finalized layer's every entry into the
  reader's union of the layers (v2l_scmp 9.7% self). The record table answers almost every read
  (v3t_rd_a 8.8%, d3r_afind 4.7, v3t_rd_s 3.5 self): 157.6M reads, 23,946 misses over 557 blocks,
  so the union served ~43 lookups a block. Admission (pl_exec, hd_aa) reads ~85 keys a
  transaction: node/adm_fast.tl accepts only forks in [T12, T14), so on this chain every
  transaction takes the whole path.

The cuts:

1. node/propose.tl rcw_one decodes the job's transaction alone, as a block's list item (pr_item,
   voter.tl vt_decode_tx), as the verifier's workers do (vs_one): nothing in the worker reads a
   header. The classification is the same bytes' (tests/node/enc_bnd, whose driver now decodes as
   the worker does).
2. The split mempool process's reader keeps no union (store/v2_delta.tl v2l_rd_scan, set by
   node/state_disk3_rd.tl d3r_start for that process only; TL_D3R_SCAN=0 turns it off): a view
   takes only the layers' ids, and its misses search the layers one by one (v2l_acct_scan,
   v2l_slot_scan, v2l_leaves_scan, the union's references). No owner-side path changes.

Rotated A/B, N=3 per arm (us/tx: per process; tx/s: included):

| Part, offered | Arm | tx/s | recovery workers | mempool | front | node |
|---|---|---|---|---|---|---|
| 1, 150k | rcw decode alone | 32,812, 32,606, 32,479 | 4.3, 4.6, 4.7 | 21.9, 23.2, 23.0 | 36.6, 36.3, 37.2 | 105.0, 107.1, 109.0 |
| 1, 150k | main acc44a17 | 33,159, 33,353, 34,435 | 7.2, 7.5, 7.1 | 22.6, 22.9, 22.3 | 36.9, 36.3, 34.3 | 108.3, 109.2, 105.1 |
| 1, 50k | rcw decode alone | 33,710, 32,767, 33,876 | 4.4, 4.5, 4.5 | 23.7, 25.8, 23.9 | 35.6, 35.8, 34.7 | 106.1, 110.9, 106.0 |
| 1, 50k | main acc44a17 | 32,681, 32,637, 33,025 | 7.4, 7.9, 7.9 | 22.3, 24.6, 25.7 | 34.3, 36.6, 36.2 | 105.8, 112.9, 112.3 |
| 2, 150k | no union | 33,390, 33,768, 32,479 | 4.9, 4.9, 4.8 | 21.1, 19.1, 20.9 | 38.8, 37.3, 40.7 | 108.2, 102.9, 110.2 |
| 2, 150k | part 1 | 32,694, 32,089, 32,711 | 4.8, 4.8, 4.6 | 23.5, 24.5, 22.5 | 36.1, 37.5, 36.0 | 107.7, 111.2, 105.9 |
| 2, 50k | no union | 33,737, 34,218, 34,863 | 4.7, 5.3, 4.7 | 21.2, 22.2, 21.5 | 38.8, 38.4, 37.1 | 106.0, 109.9, 105.1 |
| 2, 50k | part 1 | 32,535, 33,620, 32,771 | 4.9, 4.8, 3.7 | 24.2, 24.7, 19.8 | 37.5, 34.9, 36.0 | 109.5, 108.3, 95.1 |

Orders: part 1 at 150k new base base new new base (cores 0-7 at 4,024, 4,049, 4,049, 4,044, 4,024,
4,024 MHz), at 50k base new new base base new (4,074, 4,024, 4,024, 4,024, 4,039, 4,024); part 2
at 150k new base base new new base (4,024, 4,049, 4,024, 4,049, 4,032, 4,035), at 50k base new new
base base new (all 4,024). The fifth part-2 50k run (part 1 arm) sampled a lull: every process,
the serial thread included, ran 15-20% under its other runs.

- Part 1: the recovery workers drop 3.0 us/tx (-40%), with no overlap. Included tx/s is within
  the runs' spread (-2% at 150k, +3% at 50k).
- Part 2: the mempool process drops ~2.7 us/tx (-12%: medians 20.9 vs 23.5 at 150k, 21.5 vs 24.2
  at 50k); included tx/s +2.1% and +4.4% (medians). The front workers read ~2 us/tx higher in the
  part-2 arm at both rates, so the node's total moves less than the mempool's share.

After (perf as above, 150k, both parts): recovery workers 5.6 us/tx: rcw_cls 45%, of it keccak
(the expiring nonce's replay hash in eb_nonce 12%, its seen slot and hashed key 13.5%, the lane's
key in prl_job 5.8%), the decode alone 11.4%, the batch's recovery 5.8%. The mempool process 22.9
us/tx with no v2l_* function above 0.5%; what is left is admission's ~85 record-table reads a
transaction (v3t_rd_a 10.1%, d3r_afind 4.8, v3t_rd_s 4.1 self), which a fast path for the
chain's fork (node/adm_fast.tl at T14 and later) would remove.


## Admission's fast path at T14 (W4, 2026-11-29, evening)

The bench chain runs T14 and later, where node/adm_fast.tl refused every head (forks in [T12,
T14) only), so the split mempool process took handler.tl hd_aa's whole path for each transaction.
What T14 changes for txgen's tip20 shape (a direct secp256k1 0x76 on an expiring nonce, pathUSD
fees, no fee payer, key authorization or keychain) is one check, TIP-1113's root-key retirement
(handler.tl's T14 validate_state block, exec/tempo.tl tp_root_key_retired): a sender whose
account carries a nonzero TIP-1108 config commitment is invalid (inv 70), and a commitment the
state cannot answer makes the transaction unavailable (tp_cc_bad). The shape's roles charge no
gas (hd_ca_role, hd_t14_roles: no configurable signature, keychain, key authorization or fee
payer), ca_seed writes only transient storage, tp_aa_access_gas's T14 rule needs two calls, and
gas_set_fork's T14 change is the 0xef opcode; the T14 beneficiary rule (a6a8a85b) picks the
coinbase of blocks built, not the head env admission reads. T15 adds the DKG boundary check,
block-level only. So af_admit from T12 to T15 is the old path plus the sender's commitment (zero,
read IF_OK; cached with its balance per head) and the coinbase's commitment read per head.

That change is on wip/w4-admfast, not main: its box A/B lowers the mempool process's CPU but not
included tx/s at 150k offered. What landed on main is the test that checks it.

**tests/node/adm_fast_diff** (scripts/test.sh, shard 2 with adm_fast): drivers/engine_admit.tl's
COUNT 5 runs af_admit and then the full path (pl_exec's block, hd_aa with af_admit off) on each
transaction alone, on the same head state, and COUNT 2 runs them in order through pl_admit with
TL_ADM_FAST=1 and 0 (verdicts, codes, messages, every pooled entry with its sender and length).
The transactions (gen.py, signed by drivers/adm_sign.tl) are txgen's shape from every kind of
sender (funded, registered with no code, registered with [0xef], with code, no account, pathUSD
balances at max_fee - 1, max_fee, max_fee + 1 and 0) and ~100 mutations alone and in a random
stream: fees and gas around every bound (the intrinsic gas, the EIP-7623 floor, the per-tx cap,
2^64 - 1), calldata up to and past AF_MAXCD and PL_MAXIN, every valid_before / valid_after edge,
nonce keys and nonces (2^64 - 1, 2^64), fee tokens, fee payers, key authorizations, keychain
and malformed signatures, malformed lists; 2,534 transactions per state at seed 1. Every fork
T11-T15 under six states (base, pathUSD paused, a TIP-403 blacklist, the beneficiary's validator
token AlphaUSD, currency EUR, the nonce ring full): 76,020 pairs, 0 differences, the fast path
firing only where it must. 26 canaries each perturb node/adm_fast.tl once and must fail the test:
opening its fork range to T14 or T15 without the commitment check (caught by the registered
senders, inv 70), off-by-one on the fee, the intrinsic gas, the floor, the expiry, the window
and the cap, and dropping each other check.

At 51dc0793 it found pl_admit halting the mempool process (an overflow trap) on an
expiring-nonce transaction with nonce 2^64 - 1, which hd_aa accepts: rpc_pool.tl pl_walk and
pl_cut stepped to nonce + 1. rpc_pool.tl's bounded rewrite (179a72a0) steps with wadd since, so
it no longer traps; the generated set keeps such a transaction in every run.

**Box A/B** (m4-metal-large FRA2, bloat10gf, CPUS=0-7, COLD=1, rotated N=3 with per-process CPU
sampled 20 s into the load over 10 s, us/tx at included tx/s), new = the T14 fast path at
1a639fbd against its base, main 51dc0793:

| offered | arm | included tx/s | MHz (cores 0-7) | mempool us/tx | front us/tx | node us/tx |
|---|---|---|---|---|---|---|
| 150k | new | 33,773, 33,632, 34,095 | 4,073, 4,146, 4,124 | 9.5, 8.9, 8.6 | 32.8, 29.5, 28.8 | 88.7, 84.1, 81.9 |
| 150k | base | 35,001, 35,571, 34,691 | 4,074, 4,146, 4,024 | 19.7, 20.1, 19.9 | 27.1, 27.3, 26.5 | 89.9, 92.4, 89.2 |
| 50k | new | 35,576, 35,025, 36,169 | 4,024, 4,038, 4,024 | 16.3, 16.0, 16.5 | 33.0, 35.1, 33.0 | 94.3, 99.3, 93.5 |
| 50k | base | 35,325, 35,959, 35,025 | 4,147, 4,024, 4,049 | 21.2, 22.2, 21.8 | 29.4, 30.9, 30.5 | 94.7, 98.6, 96.1 |
| 150k, TL_ADM_PRE=0 | new | 31,811, 34,377, 32,808 | 4,099, (2,644), 4,146 | 11.8, 10.3, 11.5 | 33.2, 28.1, 31.7 | 94.6, 83.0, 91.7 |
| 150k, TL_ADM_PRE=0 | base | 35,494, 35,583, 36,237 | 4,049, 4,147, 4,024 | 20.6, 20.4, 19.7 | 27.9, 28.5, 27.0 | 92.1, 93.6, 90.1 |

Orders: 150k new base base new new base, 50k base new new base base new, TL_ADM_PRE=0 new base
base new new base (the 2,644 MHz is a low sample of the clock, the run's other numbers are in
line). A perf -g pair at 150k (every node process, 10 s): new 35,333 tx/s, mempool 10.1 us/tx;
base 33,673, 20.7. Admission (pl_exec and below) is 19.3% of the new mempool's samples (af_admit:
the seen slot's read through d3rs_try 14.4, af_sender 4.9, af_facts 2.3), ~1.9 us/tx, against
71.1% of base's, ~14.7 us/tx (hd_aa's tp_warm_precompiles, hd_ftw_warm and tp_cc_load reads).

- The mempool process: -55% at 150k (medians 8.9 vs 19.9 us/tx), -25% at 50k (16.3 vs 21.8).
  The node's total CPU per transaction drops 5-8 us/tx at 150k; the front workers take ~2-4
  us/tx more, the share af_wpre / af_wfin compute once the head's facts hold.
- Included tx/s: -3.5% at 150k (medians 33,773 vs 35,001; each adjacent pair lower), +0.7% at
  50k, and with TL_ADM_PRE=0 lower still, so the front workers' precompute is not the cause.
  Offered tx/s falls with it (txgen's 4 x 500 connections are closed-loop at ~36k): the RPC
  answers later. In the one pair whose node logs were kept (150k, runs 1 and 2) the RPC hold
  (node/vr_hold.tl, the pending subpool against TL_RPC_HOLD) held 63 times for 43.0 s in the new
  arm against 35 times for 22.4 s in base: admission that keeps up fills the pending subpool to
  the hold's threshold faster than the builder drains it, and each hold waits for three
  quarters. The hold's threshold and hysteresis were tuned with admission at ~20 us/tx; the next
  step is to retune them (or hold on the ready count, TL_RPC_HOLD_READY) with the fast path on,
  then rerun this A/B.

**Rebased on 442d389c, hold retuned, AWS (W4, 2026-11-30).** The wip commit a6001a61 (the T14
fast path over 442d389c) against 442d389c itself. Bench box (m4-metal-large FRA2 at 4.15 GHz,
same setup, rotated N=3; hold time, pending subpool and block fill from each run's node log):

| offered | arm | included tx/s | mempool us/tx | node us/tx | RPC hold, % of the load | pending mean |
|---|---|---|---|---|---|---|
| 150k | new | 39,729, 41,168, 39,854 (mean 40,250) | 8.5, 8.5, 9.0 | 78.7, 79.7, 80.9 | 69, 66, 69 | 48.9k-52.1k |
| 150k | base | 40,801, 38,782, 40,415 (mean 40,000) | 19.3, 19.6, 19.6 | 87.6, 88.8, 88.4 | 34, 37, 36 | 43.8k-45.8k |
| 50k | new | 40,618, 38,258, 38,639 (mean 39,171) | 16.0, 16.0, 15.9 | 88.0, 87.8, 84.8 | 14, 18, 18 | 37.3k-39.1k |
| 50k | base | 40,130, 38,831, 38,551 (mean 39,171) | 21.4, 20.2, 21.0 | 92.6, 89.6, 92.7 | 13, 15, 16 | 37.0k-39.6k |

Orders: 150k new base base new new base, 50k base new new base base new. On this base the
fast path is neutral at both loads (adjacent 150k pairs -2.6%, +6.2%, -1.4%): the hold still
engages about twice as long with it, but the pool stays at the hold either way, blocks fill
the same (12.5k-13.6k a block, 299-314 ms apart) and the earlier -3.5% does not reproduce.
Holds tried with the fast path on, one 150k run each against new 39,206 / base 39,447:
TL_RPC_HOLD_READY=24000 32,004 (the pending subpool falls to 27k and blocks shrink);
TL_RPC_HOLD_READY=36000 33,003 (the pool reaches its 64,512-entry cap and refuses);
TL_RPC_HOLD=90000 with TL_POOL_PENDING_MB=128 36,998 (the same cap, 126k offered, mostly
refused). The lone node's 58,000 stays.

AWS (scripts/netbench/aws.sh's workflow, 4 x c6id.8xlarge, T14, tip20, txgen --max-pending 0
--signing-workers 16, tps 50,000, networked hold 48,000 in both arms; the off arm is the same
commit with TL_ADM_FAST=0 as the harness default, wip/w4-af-aws-off 6488f739), both orders,
runs 46326024383 (off first) and 46326064778 (on first):

| run | arm | included tx/s | sent, all accepted | inclusion p50 / p99 | RPC p99 | interval p50 | held s (v0-v3) |
|---|---|---|---|---|---|---|---|
| off first | off | 27,370 | 27,642/s | 1.21 / 3.34 s | 92 ms | 355 ms | 0, 0, 1.1, 0.7 |
| off first | on | 27,327 (-0.2%) | 27,486/s | 0.92 / 2.66 s | 81 ms | 336 ms | 1.4, 2.2, 3.4, 3.2 |
| on first | on | 27,883 | 28,476/s | 1.45 / 3.15 s | 309 ms | 443 ms | 3.9, 6.4, 7.3, 7.0 |
| on first | off | 28,158 (+1.0% for off) | 28,900/s | 1.70 / 4.05 s | 341 ms | 467 ms | 1.1, 2.3, 3.9, 2.5 |

Included tx/s does not move (the later phase wins either way); inclusion latency falls 15-24%
at p50 and 20-22% at p99 with the fast path. Each validator accepted 7.3-7.9k RPC sends a
second (659-711k a phase, none refused) and the hold held for at most 7 s of a phase, so the
RPC is not where it stops. The mempool process is busy the whole phase in both arms (CPU 103-
132 s, admission 67-76 s a phase): the fast path admits a new transaction in 49.6-50.6 us
against 64.9-67.1 us, but with intake no longer behind, fewer peers' copies arrive after their
block (committed copies dropped before admission 179-314k against 611-739k a validator), so it
admits 1.48-1.55M peers' transactions a phase against 1.02-1.05M, and the time it saved goes
there. Admission's rate is not the networked cap at this offered load; the fast path stays on
wip/w4-admfast.

Next, for disk3's intake: a 150k profile on main (docs/REAL_STATE.md at 06f51f65) puts the split
mempool process at 17.5 us/tx and ~0.8 core (pre-execution 4.8, state reads 6.1, keccak 2.2, pool
2.1, decode 1.7), so its state reads and keccak are the next targets; 8f4f3866 already answers the
ring and seen reads from disk3's nonce-ring tables instead of the store.
