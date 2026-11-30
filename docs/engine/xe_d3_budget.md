# xe over disk3: L's budget and the per-stage table for 100k

Status: 2026-11-30, the scoreboard for the xe-over-disk3 engine (STATE_FILES=xe XE_COLD=disk3, the harness defaults
since 03b98a4c: TL_XE=3 TL_XE_SRC=0 TL_V3_PF=4 TL_PAR=0 TL_WARM_BUILD=0) on its way to a verified 100k tx/s
(docs/ENGINE.md section 10). Each row: the stage, the lane that owns its cut, today's measured cost and the 100k budget
from ENGINE.md 10.1. Update a row with each landed cut (commit, run). L is the leader's serial thread; off-L costs are
core-µs per included transaction. 100k on CPUS=0-7 leaves 80 core-µs/tx in all and 10 µs/tx on L; the model plans
L at 5.1.

Measured at main 68ca7088 on one m4-metal-large (EPYC 9254, 4,060 MHz busy), bloat10gf, cold phase, 150k offered
(TXGEN_PIPES=4 TXGEN_CPUS=8-23 LOAD_ACCOUNTS=1250 --max-pending 0), CPUS=0-7, MEM_CAP=24G: included 54,103 tx/s
[52,680, 54,440, 54,103] (disk3's default on the same box 45,003, N=1). Off-L rows: perf over every node process
(cpu-clock 499 Hz, 30 s from 25 s after the RPC answered), two runs. L rows: perf with call chains on L (999 Hz,
frame pointers, 30 s) in the bloat75gf cold phase at the same commit and load (52,418 tx/s), whose L total (10.80)
matches the 10 GiB runs' (9.91, 11.48); each row is a subtree's inclusive time.

## L (serial)

| stage (call subtree on L) | owner | today µs/tx | 100k budget | notes |
|---|---|---|---|---|
| x3's hot segment (x3_hot: ring fill 1.53 of which nonce-ring answers 0.50, nonce puts 1.04, balances 0.48, prep 0.56) | SCHED / W8 (reads) | 2.47 | 2.0 (exec: fill, kernel, emit) | x3_ring_need's record-table reads are d3_slot calls |
| general segment and import driver (imp_execute beyond x3_hot) | W5 | 1.01 | in exec's 2.0 | |
| xe pipeline outside the import (xe_hot_put / x3_tail 1.78, key hashing keccak256_many 0.85 in part) | SCHED | 2.48 | 0.3 (selection) | |
| state reads on L (d3_slot: v3t_sfind 1.0, hot-table answers 0.5, slot hashing 0.3; inside the rows above) | W8 (P stage) / W1 | 1.95 | 0.5 resident, 0 cold | keep every miss off L (ENGINE.md 10.2) |
| block begin (xe_block_begin: disk3's v2 view advance on L, d3x_pre / sd2r_advance / v2_load_index 1.02) | W1 | 1.79 | 0 | the reader view's index reload belongs off L; TL_V2_SHX: d3x_pre 0.68 -> 0.46-0.53 by L's timers, banks taken for ~40% of generations (the lagging mempool reader's pin holds the rest); left: the meta chain's parse ~28 ms and the layers' union ~35 ms an advance |
| seal (xe_seal_block: disk3 seal and keep, d3x_build staging 1.16 incl. 0.6 kernel (madvise, faults); tx and receipts tries 0.63) | W1 (staging), SCHED (tries) | 1.58 | 1.0 build+seal, 0 receipts root | TL_D3X_RING (default the record budget / 16 within 512..1024 MiB): d3x_build 1.01 -> 0.20 and d3x_reclaim 0.24 -> 0 by L's timers; at bloat1gf on bfae3922 0.87 -> 0.17 and 0.24 -> 0, L's page faults 0.294 -> 0.009 a transaction (docs/REAL_STATE.md) |
| finalize and commit (vt_fin_ovl: d3_commit_to 1.11: record-table commit 0.40, nonce-ring tables' adopt 0.41-0.72) | W1 | 1.45 | 0.5 | d3_commit_to 1.07 -> 0.61 by L's timers: v3t_commit1's one walk (TL_D3_CFUSE) 0.38 -> 0.20, the ring's reclaim gone; the nonce feeder's adopt (d3hf_step) 0.37 either way (TL_D3HF_KEEP neutral at 10 GiB) |
| consensus thread work on L (sx_report, cct) | W6 | ~0.5 | 0 (own thread at 300k) | |
| **L total** | | **10.80** (9.91-11.48 at 10 GiB) | **5.1** | |

Whole-run leader split at 150k (10 GiB, per block): a block every 293 ms holds ~16.5k transactions; the build takes
120 ms (execution 91, state root 19, seal 26 ms) and the leader then paces ~160 ms. L is busy ~40%: at 150k offered the
cap is the senders' answered rate (55-57k offered against 2,000 in-flight slots), not L, and the state root is 1.4 µs/tx
(19 ms a block), not the dominant wait.

## Off L (core-µs/tx)

| stage | owner | today | 100k budget |
|---|---|---|---|
| front workers (HTTP, JSON, decode, keccaks; their kernel time 9.3-9.6) | W5 | 23.7 | 20 |
| recovery workers (batched sender recovery) | W5 | 3.2-3.5 | in front's 20 |
| admission (disk3's split mempool process: pre-execution 4.4, state reads 5.3, keccak 2.1, pool 2.4) | W1 / ADMIT | 16.3-16.5 | 2.0 |
| forked readers (the block's misses: v2 pages and store) | W1 / W8 | 7.4-7.6 | prefetched 1.0 + cold 3.3 |
| r3 workers (4) | W2 | 6.7-7.2 | 5 |
| stager | W1 | 4.3-4.7 | 6 |
| nonce-ring tables' helper (keccak) | W1 / W2 | 1.6-2.7 | in admission's |
| **node total** | | **75.3-75.4** | **44** |

## Changes

- 2026-11-30, bfae3922, the store-off-L landing by its knobs on one binary (before: TL_D3X_RING=0 TL_D3_CFUSE=0 TL_V2_SHX=0; docs/REAL_STATE.md): bloat1gf, 150k offered, TL_XE_SRC=1, N=3 interleaved on one m4-metal-large (sv_w8MVaoAwwN23g, 4,060-4,061 MHz): L 10.10 -> 9.08 us/tx, L's page faults 0.294 -> 0.009 a transaction, included 85,469 -> 93,182 tx/s (+9.0%). By the L line: d3x_build 0.87 -> 0.17, d3x_reclaim 0.24 -> 0, d3s_commit1 0.36 -> 0.19, d3_commit_to 1.0-1.2 -> 0.44-0.49, d3x_pre 0.07-0.26 -> 0.44-0.53 (the bank wait); the five -1.4 us/tx. TL_D3X_RING=1024, TL_V3_RT_POP=2 and TL_D3R_SXOWN=1: within noise (+0.9%, +0.3%, +1.3% tx/s; L 9.03-9.29), no default changed. The ring takes ~1,183 bytes a transaction: 512 MiB holds ~15 blocks of 30k.

- 2026-11-30, 8202b934 at X-M4 settings (xe's intake, admission in its own process): L 12.07 µs/tx over disk3 against 7.36 in memory; the 4.7 split in docs/REAL_STATE.md ("the disk tier costs L 4.7 µs/tx"): ring and seen fill +1.61 (W8), staging for the stager +1.06 with 0.29 page faults per transaction (W1), block begin +1.05 (W1), finalize and commit +1.03 (W1), record-table version chains for the general segment and x3's puts +1.85 (W8/IFACE, state_iface.md phase 2).

- 2026-11-30, cce78930: with xe's intake (TL_XE_SRC=1, admission in its own process), the store reads on L fell 0.44 -> 0.001 per transaction (2.6 -> 0.02 µs/tx), build 297 -> 190 ms a block, 62.2k -> 76.5k tx/s at bloat1gf 150k (docs/REAL_STATE.md). The L rows above are for TL_XE_SRC=0 at 68ca7088; a profile of the xe-intake configuration replaces them next.

- 2026-11-30, first table: 68ca7088.
- 2026-11-30, W1's L store stages (TL_D3X_RING, TL_D3_CFUSE, TL_D3HF_KEEP, TL_V2_SHX): on one m4-metal-large (EPYC 9254, 4,145
  MHz busy), bloat10gf cold, 150k offered, CPUS=0-7, MEM_CAP=24G, xe over disk3 at the harness defaults, N=3
  interleaved, the knobs all off against all on: included 55,433 / 56,661 / 56,754 -> 62,027 / 64,948 / 63,050 tx/s
  (medians +11.3%). L us/tx from the memory line's "state_disk3 L:" (the stage's us over the run's included
  transactions; not the perf rows above): d3x_build 1.008 -> 0.204, d3x_reclaim 0.239 -> 0, d3s_commit1 0.380 ->
  0.197, d3hf_step 0.368 -> 0.370, d3_commit_to 1.068 -> 0.609, d3x_pre 0.585 -> 0.563 (two banks; three banks,
  same binary: 0.683 -> 0.534 and 0.461).
