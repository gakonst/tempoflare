# EXEC_ENGINE: the xe in-memory execution engine

Status: in progress (2026-11-28). The xe engine (src-tl/xe/, STATE_FILES=xe) targets 100,000+ landed tx/s in memory on one node (bench box m4-metal-large, EPYC 9254, node on CPUS=0-7), state roots identical to the reference. At 100k tx/s on 8 cores the budget is ~80 us of CPU per transaction in total and at most 10 us per transaction on any serial stage. Each lane writes its own section; numbers come only from bench boxes, N >= 3, with the commit they ran on.

## 0. xe in memory at 1M tx/s: the per-transaction cost model (ARCH)

Status: v1, 2026-11-30. Owner: ARCH (the swarm's architecture lane); every work lane reports its numbers into it. It builds on [docs/ENGINE.md section 10](ENGINE.md) (the 1M model for xe over disk3, 8c3e3f00) and says where xe in memory (STATE_FILES=xe, no cold tier) differs. Measured cells cite commit, box and N; *(target)* is a budget, *(est.)* an estimate that still needs a measurement. Results come only from bench boxes (m4-metal-large, EPYC 9254), N >= 3 interleaved, same-commit arms.

**Scope of every xe number in this document**, unless a row says otherwise: lone validator, tip20 hot shape, two tokens, pathUSD fees, bloat1gf, 60 s cold. xe has run only as a lone validator: none of these numbers is a node-vs-node comparison until xe runs with peers (headline milestone (a) below). Microbenchmarks (the kernel, xai, r3_bench) are offline and name their own shape.

Terms used below:

- **L**: the leader's serial thread, in the consensus process. It orders blocks and today also executes, emits, seals and waits for the root.
- **Front workers**: the processes that receive eth_sendRawTransaction over HTTP, decode each transaction once into a 256-byte record (**XR**, src-tl/xe/xe_rec.tl), hash it and recover its sender.
- **Admission**: dedup, the replay (seen) check, the fee and balance check and the pool, before a record is ready for L.
- **Execution lanes**: pinned processes forked once, each owning a range of account indexes, that run a block's hot segment in parallel (xe_par_block, section 3). Not the swarm's work lanes (SCHED, ADMIT, ROOTS and the others), which own the rows.
- **r3**: the state-root workers (store/r3.tl). **The sealer**: the process that builds the transactions and receipts roots and the bloom and seals the block (src-tl/xe/xe_seal.tl).
- **core-us** is CPU time on a core whose sibling thread is idle; **thread-us** is time on one of the box's 48 hardware threads with both siblings busy.
- **Scoreboard config**: CPUS=0-7 (8 cores), MEM_CAP=24G, txgen's tip20 load at 150k offered (scripts/engine/xe_box.sh run).

### Milestones

A milestone is landed tx/s of txgen's tip20 shape in memory on one bench box, N >= 3 interleaved runs on one commit, and **every run's chain replayed block by block by Rust tempo with identical roots** (scripts/engine/xe_box.sh verify, which runs scripts/verify/rust_replay.sh: rust_import_ok=1 over every block the run finalized, so xe_box.sh show prints tps=N). A run whose chain does not verify is not a milestone, whatever its tx/s. From 2026-11-30 a chain only tempolang's own full validator imported all_ok is TL_ONLY (show: tps=TL_ONLY:N), not verified: that validator shares exec/, the genesis and the gas tables with the producer. The rows below marked verified before then were verified that way. This table is updated as lanes post verified numbers. The 100k row of record is X-M4 (29a20b37, main). The best verified row is the bench's phase 1 at f5c1d1db8, 139,478 at 250k asked with txgen on a second box; the next headline, 200k, is not reached.

Rules for every row (the lead's decisions, 2026-11-30):

- **Landed tx/s** is load.sh's tps (xe_box.sh show) over the whole phase, never the P lines' busy-phase rate.

- **The r3 fix.** Every bench binary is built at or after 1812e072, which fixed a wrong state root in r3: a leaf's 8-bit block tag aliased every 256 blocks, so long-lived r3 workers missed dirty leaves. xe and the full node share r3, so a run on an older binary does not count, verified or not.
- **Verified against Rust tempo.** From da80e1c2 (#808) xe_box.sh verify's default verifier is Rust tempo's block-by-block replay (scripts/verify/rust_replay.sh): every block the run finalized, every header, root, gas and receipts check (rust_import_ok=1, rust_blocks equal to the finalized height). It is the strongest form, and every row from here on uses it. Each row's verify cell names its verifier: Rust replay, or, for the older rows, tempolang's full validator with r3 not linked.
- **What a row carries** (xe_box.sh from 943cb1d4 on): gate_mhz, the node's env, the cgroup's memory.events, and INVALID(mem) or INVALID(clock) when the run hit the memory cap or failed the clock gate. Verified rows use xe_box.sh at 943cb1d4 or later.
- **The verifier never runs r3.** It computes every root on its own (store/mpt_mem.tl). A row counts as clean when its verify bundle's commit is after 9dfdcc94 and TL_FULL_R3 reached the verifier only as an xe_box.sh run argument (not exported, not a prefix); missing logs alone do not disqualify such a row. From now on every verified run keeps its verify logs, and once IFACE's fix lands uses the r3-free verifier, which pins r3 off and fails on r3's log line, and carries its import_roots field (the root check on every block).

- **The clock.** A run whose xe_box.sh gate reports below 3,900 MHz all-core on the node's CPUs is INVALID; xe_box.sh records the MHz with the row.
- **The bundle.** xe_box.sh pack carries xe's defaults (FULL_R3=1, 4 r3 workers) and prints the node's environment with each row (IFACE).
- **The load generator.** From 200k up, txgen runs on a second bench box; two-box mode and what it changes at 100k are being measured. Every row says where txgen ran.

| Milestone | Box config | Node CPU per tx | Serial cap per tx (100% / 70% busy) | Nonce window | Verified tx/s (median [runs]) | Commit | Verify passed |
|---|---|---|---|---|---|---|---|
| verified baseline, **WITHDRAWN** (binary before 1812e072) | scoreboard, TL_RPCW=8, 4 r3 workers, txgen on the same box | | | 10 s | 81,291 [80,551, 81,291, 81,301]; in-memory full node 37,531 (+116.6%) | a1b957b51's tree on 809f5648 (ADMIT) | imported all_ok, but the bench binary predates 1812e072, so it does not count; rerun past 1812e072. (That verify's full validator ran without r3: VERIFY_BUNDLE was a plain STATE_FILES=full pack with r3 not linked, its roots from store/mpt_mem.tl.) |
| best so far | scoreboard, TL_RPCW=6 | | | 10 s | 78,114 [78,114, 78,210, 77,969], **UNVERIFIED** | 468aef0b (before 1812e072: does not count) | **no**: import_ok=0 on every chain (verify exits 62 in genesis synthesis, before block 1) |
| best so far, admission in its own process | scoreboard, TL_XE_ADM_PROC=1 (SHARD) | | L 7.9 us/tx serial, 90% busy | 10 s | 105.7k (N=1), **UNVERIFIED** | 4619a824 (before 1812e072: does not count) | **no**: not import-verified |
| **100k: row of record (X-M4)** | scoreboard: CPUS=0-7, MEM_CAP=24G, txgen on the same box; gate 4,049-4,074 MHz. Scope: lone validator, tip20 hot shape, two tokens, pathUSD fees, bloat1gf, 60 s cold | 62-63 us/tx measured | | 10 s | **104,642 [104,082, 105,022, 104,642]**; block p50 / p99 246-249 / 415-424 ms; cgroup peak at memory.max. In-memory full node 37,352 (98 us/tx, p50 318 / p99 428 ms); Rust tempo 20,823 (370-379 us/tx, p50 290 / p99 475 ms): xe is 2.80x the in-memory node and 5.03x Rust, all three lone validators | **29a20b37 (main)** | **yes** (verifier: tempolang's full validator, r3 not linked): every chain imported, 0 r3 lines in the verify logs |
| 100k (first verified row, branch) | scoreboard: CPUS=0-7 (8 cores), MEM_CAP=24G; txgen on the same box | <= 80 core-us | 10 / 7 us | 10 s | **105,257 [104,862, 105,257, 107,916]**, TL_RPCW=6 TL_XE_ADM_PROC=1, against 79,035 with admission in the leader; 50k offered: 48,027 against 43,544 (LAT50) | 519fa95a (688a339e + the admission process, past 1812e072), branch; the admission process is **on main since 326484ca, the default since 29a20b37** (a verified row on 29a20b37 itself is pending, SHARD) | **yes** (verifier: tempolang's full validator, r3 not linked): every chain all_ok; gate 4,060 MHz |
| 100k (second verified row) | scoreboard: CPUS=0-7, MEM_CAP=24G; txgen on the same box | <= 80 core-us | 10 / 7 us | 10 s | **110,064 [109,266, 110,522, 110,064]**, TL_RPCW=8 TL_XE_ADM_PROC=1 TL_FULL_R3_W=4 TL_BS_W=1, perf attached to L (SCHED) | 386fc444 + 4619a824, past 1812e072, branch; the admission process is **on main since 326484ca, the default since 29a20b37** (a verified row on 29a20b37 itself is pending, SHARD) | **yes** (verifier: tempolang's full validator, r3 not linked): every chain all_ok |
| 100k (third verified row) | scoreboard: CPUS=0-7, MEM_CAP=24G; txgen on the same box; gate 4,060 MHz | 90-95 us/tx measured | | 10 s | **108,138 [107,656, 108,138, 109,273]**, TL_RPCW=6, admission process on; block p50 / p99 239-241 / 423-428 ms; cgroup peak at the 24 GiB memory.max within 250 KB, oom=0, RSS 20.7 GB. 100k offered: 95,549 on against 64,334 off, with 0.5-1.2% refused at the front (SHARD, TPC) (LAT50) | 519fa95a, the code on main since 29a20b37 | **yes** (verifier: tempolang's full validator, r3 not linked): every chain all_ok |
| **best of record (bench phase 1): 200k not reached** | CPUS=0-7, MEM_CAP=24G, **txgen on a second box**; gate 4,060 MHz; memory.events 0 in all 18 runs. Scope: lone validator, tip20 hot shape, two tokens, pathUSD fees, bloat1gf, **30 s cold** | 48 us/tx measured | | 10 s | **139,478 [136,960-139,527] at 250k asked** (offered 189-194k; p50 / p99 201-206 / 434-447 ms; peak 22.2 GB, 19.5 non-reclaimable); **135,692 [134,631-136,627] at 200k asked** (offered 176-178k, node-bound; p50 / p99 204-216 / 428-446 ms; peak 22.1 GB). In-memory full node 53,073 / 52,852, Rust tempo 21,786 / 21,626 (76 and 339 us/tx; both paced by their own intake): xe is 6.4x Rust and 2.6x the in-memory node at 250k | f5c1d1db8 (main, TL_XE_FULL=2 by default) | **yes** (verifier: Rust 1.19.0 block-by-block replay, and a FULL_R3=0 mpt_mem check), every tempolang chain |
| best of record, 150k on the node's box (bench) | CPUS=0-7, MEM_CAP=24G, txgen on the node's box; gate 4,060 MHz; memory.events 0. Scope: lone validator, tip20 hot shape, two tokens, pathUSD fees, bloat1gf, 30 s cold | 52-53 us/tx measured | | 10 s | **125,872 [124,843, 125,872, 128,417]**, offered 146-147k, node-bound; p50 / p99 228-230 / 428-437 ms; cgroup peak 21.8-21.9 GB. In-memory full node 51,095 (82-83 us/tx), Rust tempo 21,720 (338-344 us/tx): 2.46x and 5.80x (docs/REAL_STATE.md, 94f7e2b2a) | f5c1d1db8 (main) | **yes** (verifier: Rust 1.19.0 block-by-block replay, and a FULL_R3=0 mpt_mem check), all 6 chains |
| 200k | scoreboard: CPUS=0-7 (8 cores), MEM_CAP=24G | <= 40 core-us | 5 / 3.5 us | 10 s | - | - | - |
| 200k, attempt (not passed) | scoreboard, TL_RPCW=8, admission process (default); **txgen on the same box** (diagnostic: the rule puts it on a second box from 200k); gate 4,060 MHz | 57.4-58.6 us/tx measured, 5.9-6.0 of 8 cores | L 4.9 build + 3.2 finalize = ~8.2 us/tx, 87-88% busy | 10 s | 200k offered: 98,966 [98,292, 98,966, 99,826]; 250k offered: 99,176 [99,958, 99,176, 98,683]. Capped by txgen (157-161k sends/s on 28 of its 32 cores, ~180 us of CPU per send; 3.25-3.56M refused as txpool full) and by L at ~103k (LAT50) | 29a20b37 (main) | **yes** (verifier: tempolang's full validator, r3 not linked): all 6 imported by the r3-free full validator, logs kept |
| 500k | whole box: 24 cores / 48 threads | <= 96 thread-us (~60 core-us, est.) | 2 / 1.4 us | **<= 6 s** | - | - | - |
| 1M | whole box: 24 cores / 48 threads | **<= 48 thread-us (~30 core-us, est.)** | **1 / 0.7 us** | **<= 3 s** | - | - | - |

Two headline milestones stand beside the tx/s ones; a tx/s row is a lone validator's until (a) passes, and the hot shape's until (b) does:

| Headline milestone | What passes it | Owner | Status |
|---|---|---|---|
| (a) multi-validator xe | n=4 validators with live followers: gossip on, followers verify with xe's own verify path, TL_XE_MULTI the default; every follower's roots identical; landed tx/s reported at the same offer as the lone validator's | IFACE, CONS | code on main: 50138b1c, 292373ac, dc2b0850e (follower xe verify at 59,176 tx/s of import, hot-transaction gossip, TL_XE_MULTI on by default); the networked n=4 row is not run yet, so every row is still a lone validator's |
| (b) a realistic mix | a load with many tokens, fee tokens other than pathUSD, sponsored (fee-payer) transactions and a spread of sizes, against the same verify; landed tx/s reported beside tip20's | LAT50 builds the mix | load not built yet |

What the budget is at 500k and 1M:

- **48 threads.** 48 hardware threads x 1 s / 1M tx = 48 us of thread time per transaction, for every node process together.
- **SMT.** The 48 threads are 24 cores with two threads each. Every cost in this document was measured with the sibling idle (CPUS=0-7 are 8 distinct cores). With both siblings busy a thread runs at ~0.6-0.65 of a lone core *(est.: ~1.25x a core's throughput with SMT; not measured on the bench box yet, ARCH)*. So the 1M budget is ~30 us/tx of the lone-core costs this document quotes, and the parallel column below is kept under that.
- **The load generator leaves the box.** Today txgen runs on 32 of the box's threads (TXGEN_CPUS=8-23,32-47). From 200k up it runs on a second bench box, so the node has all 48 threads at 500k and 1M.
- **Serial at 70%.** A serial stage at 1 us/tx keeps a core 100% busy at 1M, with no room for jitter. The serial target is 0.7 us/tx; 1 us is the cap.
- **The nonce ring.** The expiring-nonce ring holds 3M entries, so sustained tx/s <= 3M / validity window (ENGINE.md section 2): 300k at txgen's 10 s windows. 500k needs windows <= 6 s and 1M <= 3 s, or a larger ring (a protocol change; owner: CONS, the consensus lane).

### Review findings (independent review of main 29a20b37)

Each lane verifies its findings against the code, fixes the real ones (smallest change, A/B N >= 3 on one commit past 29a20b37, every chain imported) and pushes back on the wrong ones with evidence. ARCH keeps this table as lanes report.

| Finding | Owner | Status |
|---|---|---|
| Label every current xe number with its scope (lone validator, tip20 hot shape, two tokens, pathUSD fees, bloat1gf, 60 s cold), stop calling xe node-vs-node until it runs with peers, and add the multi-validator and realistic-mix milestones | ARCH | fixed: this section, and a scope line under every xe section of docs/REAL_STATE.md |
| Channel 6's dead paths (streamed selections, the overlapped build, sub-blocks) | CONS | fixed: deleted in 7692112e (+88 / -2,057 lines, ~170 MiB of buffers); ratchets 31d927b4 |
| A bound on the proposer's timestamp (medium, correctness) | CONS | rejected: already enforced. vt_node_certify (voter.tl:1983) withholds certification while ts > the local clock, and simplex.tl:1579 finalizes only on certify; Rust tempo does the same (wait_until_timestamp, 0 ms drift) and its block validity has no future bound, so adding one would split consensus. Before T14 Rust also withholds notarize |
| The consensus thread spin-polls and intake sits on L (medium, perf) | CONS | rejected: at aca1aa76 L never polls with timeout 0 (702 polls in 3 s, all 1 ms); node_intake is 2.2% of L (~0.2 us/tx); the eventfd wake exists. Rows 102,449 at 150k, 108,402 at 200k |
| Check the pace first in the main loop (low, perf) | CONS | rejected: the check costs ~0.001 us/tx; the node_due wake lost on the box, 107,966 against 106,314 median (-1.5%, N=3, every B row under every A row): proposing sooner makes smaller blocks |
| Cut blocks when full | CONS | TL_XE_FULL=1 rejected on TL_XE=3 at a slower L (-5.1% at 150k, -3.6% at 200k, verified, 386fc4446). **TL_XE_FULL=2 adopted** (cut only when the queue holds a whole next block): +13.9% at 150k, verified N=3 with X-M4's arguments (unset 105,976, FULL=1 117,058, FULL=2 120,693 medians); 200k single box N=1 121,903 (+15.8%). The default for TL_XE=3 and 4 since f5c1d1db8; TL_XE_FULL=0 keeps the old cadence |
| Followers on xe (high, bench validity) | CONS | fixed in code: 50138b1c, 292373ac, dc2b0850e; a follower imports at 59,176 tx/s through xe verify (follower xe verify, hot-transaction gossip, TL_XE_MULTI by default); the networked n=4 row is pending. Earlier: TL_XE_MULTI=1 (4 validators, identical roots) is on main since 759b727b; the follower verify path, x3 kept across peers' blocks, hot-record gossip and the default are in progress; the networked n=4 row is next |
| Finalize: mempool removal decodes and re-hashes the block (directive 3) | ADMIT | fixed: b141df58b (mp_hx an 8-slot digest-keyed ring, hot transactions skip mp_include, the receipts ring 32 digest-keyed entries, counters, and a bench failure on rx > 0). Finalize on L 1.0 -> 0.84 us/tx (-17%), tx/s within noise, N=3 verified. CONS's b6cb8145 is dropped |
| Auto-saturate pools (directive 1) | CONS, TPC, SHARD | pending: r3's default of 4 workers equals the best manual setting on 8 CPUs; TL_RPCW is TPC and SHARD's |
| Static allocation on L (directive 2) | ALLOC, CONS | pending: ALLOC's 8a841cde; faults per block on L measured with the finalize A/B |
| The nonce ring (3M / window) | CONS | pending: TXGEN_VALID_SECS (030817d0) sets the bench's window; a protocol change needs a TIP |
| Block parts (short-id v2 design) and the speculative build | CONS | kept |
| 1: x3, x4 and xe_seal each encode hot receipts | SCHED | fixed on branch wip/xe-rv-rcpt (d4187805, gated, queued behind TL_XE=4): one shared hot-receipt encoder with a checked memo read, test-only dead code deleted; receipts byte-identical, throughput-neutral |
| 2: the general segment's RLP round trip | SCHED | rejected: 0.0005 us/tx, and the import is needed for the hot segment's writes and journal mark |
| 3: balances re-read | SCHED | pending: -0.11 us/tx; needs a rework on #824 and a box A/B |
| Admission's flag mask cleared the calldata offset's low bit: hot transferWithMemo receipts had the wrong memo (correctness) | SHARD | fixed: 6abe7071 |
| Refusals at 100k offered: the admission pool's size | SHARD | fixed: auto-sized from the box (467c04e0, 6a35aa33..21c5230e). At 100k offered, 94.1-95.7k landed with 43-125k refusals became 95.9-96.4k with 0; at 150k within noise, blocks 27.3k -> 31.1k transactions |
| Account index fills | SHARD | fixed: 7077120c (a sender is indexed only once admission admits it) |
| Base fee 0 in admission | SHARD | fixed: 2db88bb5 (admission compares the max fee with the head's base fee) |
| The seen cache against the 300 s window | SHARD | fixed: 577300f1 (a repeat whose seen cell was overwritten goes to today's path) |
| The ring stall in admission | SHARD | fixed: 04a058ab (a record whose sender's balance is not published is parked; the ring goes on). 150k offered, TL_RPCW=8, 4,060 MHz, every chain Rust-replayed and imported by the full validator. On bfae3922: fix 135,988 / 135,674, main 135,573 / 132,668 / 136,506. On 5a5c864a: fix 135,053 / 134,690, main 135,397. Ring-wide waits 52k-161k passes to 0 |
| The pool reads the root cgroup's memory.max, not the node's | SHARD | fixed: f19fcbd5 (the node's own cgroup; default stays 2^18) |
| The hot path covers two tokens only | SHARD | pending: needs the realistic mix (headline milestone (b)) |
| Admission shards | SHARD | pending: not a bound below ~500k |

### The plan (2026-11-30)

L, the leader's serial thread, is the bound from ~105k up: at 29a20b37 it spends ~8.2 us/tx and is 87-88% busy at ~103k (LAT50), and blocks are cut by its build deadline, not by bytes. Two tracks:

- **Track A: L's serial budget to <= 3.7 us/tx**, a ceiling of ~250k at 90% busy. It moves off L, or cuts:
  - finalize and the RPC store, 3.2 us/tx (ADMIT, ALLOC): the block is decoded once, each transaction hashed once, and the RPC store kept off L;
  - the roots, 1.6 (TPC): the receipts root and the r3 wait leave L;
  - the seal, 1.0 (TPC): to a sealer stage;
  - the block store and consensus bookkeeping (CONS).
  Follower verify and the network belong to the network pipeline lane, so every other validator keeps up with L.
- **Track B: a parallel hot segment** (SCHED, with IFACE's conflict graph), to <= 0.5-0.7 us/tx serial, the 1M target. L orders and dispatches; account-sharded execution, emit and keys run in parallel; SHARD owns the serial fallback. Everything but ordering and the kernel leaves L.

**Why sharding is reopened.** SCHED rejected account shards for the hot shape (section "SCHED: the leader at 110k landed") because P=6 bought 1.89-2.17x for 2.8-3.2x the core time: it optimized core time per transaction. The bound now is L's serial time, not cores: at 1M every serial microsecond is a whole core, and the box has cores to spare. A 2x speedup at 3x the cores is a win when it takes serial work off L. Track B is judged by L's serial us/tx and landed tx/s, not by core time.

**L's per-stage table.** Lanes report into it, before and after every change: bench box (>= 3,900 MHz), the commit, N=3 medians, us/tx on L per landed transaction. The baseline is LAT50's at 29a20b37, 200k offered, ~99k landed.

| L's stage | Baseline (29a20b37) | Track A target | Track B target | Owner | Latest (commit, us/tx) |
|---|---|---|---|---|---|
| exec without the root (records, fill, kernel, keys, emit) | 2.04 | 2.04 | <= 0.3 | SCHED, IFACE | - |
| roots: the receipts root and the r3 wait | 1.66 | 0 | 0 | TPC, ROOTS | - |
| seal | 0.98 | 0 | 0 | TPC | - |
| rest of the build (overlay, broadcast, receipts) | 0.22 | 0.22 | 0.1 | ADMIT | - |
| block store and consensus bookkeeping (inside finalize and the loop) | in finalize | off L | off L | CONS | - |
| finalize: RPC store, mempool removal, commit | 3.24 | <= 1.4 | <= 0.2 | ADMIT, ALLOC | ADMIT b141df58b: mempool removal 1.0 -> 0.84 (finalize -0.16) |
| **L in all** | **~8.2** | **<= 3.7** | **<= 0.5-0.7** | | |

Rules for a result: N=3 bench-box medians at >= 3,900 MHz, Rust 1.19.0's replay and the r3-free check on every chain. A micro-gain needs layout-ab K >= 8; an end-to-end change under 2% is noise.

### The stages

Every measured cell below ran before 1812e072. They stand as costs until re-measured; r3's rows (worker CPU, close-to-root, L's root wait) can move with the fix, since workers now process the leaves they used to skip, and are re-measured first (ROOTS).


Today: bench box, scoreboard config (TL_XE=3 TL_XE_SRC=1 TL_FULL_R3=1, MEM_CAP=24G, CPUS=0-7, tip20 at 150k offered), per landed tx, unless the cell says otherwise. ENGINE 10.1: that table's 1M cell (L us/tx / parallel core-us/tx / cores). xe at 1M: serial us/tx / parallel lone-core us/tx / cores of the box's 24 *(target)*.

| Stage | Today, measured | ENGINE 10.1 at 1M | xe at 1M | The design that gets there |
|---|---|---|---|---|
| RPC receive and parse: HTTP, JSON, hex, RLP, the four keccaks, the answer, syscalls | Front workers ~28-34 in all, recovery included (6 workers at 4.7-5.6 each, ~0.35-0.4 core each at ~70k; TL_RPCW=6, c6412a3a, not import-verified, TPC). Per request (Hand): recv and parse ~5, keccak, recovery and copies ~17, answer and loopback send ~6; ~13 of it kernel time. xe_fe's decode 1.16 and keccaks 0.44 (8-way). ARCH's profile (0d54265d, 2,500 MHz): 45.55 in all, syscalls 16.61 (sendto 11.05), recovery ~18.7, parse and answers 5.24 | 0 / 9 / 9.0, recovery included | 0 / **3.0** / 3.0 | Many transactions per request (JSON-RPC batches of 64, or a framed binary ingress for gateways and txgen), one io_uring enter per loop with multishot receive, decode straight into XR. Syscalls go from ~10-13 to <= 1 us/tx |
| Signature recovery | 7.1-7.3 in the front workers at batch 256 (8-lane IFMA, docs/ENGINE.md section 8); ~27 at batch 1-2 | inside the front's 9 | 0 / **7.2** / 7.2 | Fully parallel, batches kept full at every offer, spread across admission shards (SHARD). This is the model's floor: 7 cores on every validator at 1M |
| Admission: dedup, seen, fee and balance check, pool | 0.20 (batch) + fin 0.04 in the consensus process, between L's steps; ~0.5 page faults/tx from its reads of the node state (section "Allocation and layout"). ARCH's profile: 2.23 on L at 2,500 MHz, 40% of it keccak | 0 / 1.0 / 1.0 | 0 / **0.5** / 0.5 | Admission shards by sender in their own processes, reading only xe's columns, each feeding a ready ring; zero faults after start |
| Ordering on the leader (L) | **L: 7.31 us/tx of CPU** (26cd8ea, N=3, 24G, ~49.7k landed); 7.7 in TPC's front-worker sweep; ~56% busy at ~78k (468aef0b). ARCH's profile: 25.5 at 2,500 MHz, saturated, with the root inline and the RPC store on L | 0.05 + the rest of L's 0.27 | **0.3** / 0 / 0.3 | L only orders: it pops ready refs, assigns positions and lane slices, closes the block's accumulators (ring_ptr, fee manager balance, collected fees) and hands one record per slice to the execution lanes, r3 and the sealer. Nothing per transaction on L reads or writes state |
| Execution: records, ring and seen fill, kernel | Kernel alone 0.085-0.098 at 20k accounts, 0.109-0.115 at 1M (one core). On L: records 0.06, ring and seen fill ~0.6, kernel and keys 0.24 (SCHED) | 0.1 / 1.5 / 1.6 | 0.05 / **1.5** / 1.5 | Account-sharded execution lanes (xe_par_block's two phases, section 3) within one CCD each, the fill for block N+1 prefetched while N runs. P=6 in one CCD runs 2.1x serial today; across CCDs the barrier waits ~350 us a 20k block, so credits that cross CCDs are batched per slice |
| State writes (emit) | ~0.7 on L: final values into L's node state and the early r3 stream; receipts 0.26 of it (SCHED) | inside execution | 0 / **0.8** / 0.8 | The execution lanes append their write-set slices (40 B entries); the arenas are authoritative and the node-state apply runs in its own process, behind L |
| State roots | r3 workers 3.39 no bloat / 3.95 at 10 GiB (R=8, 40k tx per 400 ms block, 2bb4cb10, N=3); close-to-root 10-12 ms. L's root wait 0.69 with 4 workers, 2.27 with 2 (969bc404, N=3). Sealer roots (tx, receipts, bloom) 1.1-1.4 on a dev machine, no box number (ROOTS) | 0.02 / 3.5 + 0.8 / 4.3 | 0 / **4.0 + 1.2** / 5.2 | Deferred root (TL_XE_DEFER=1): L closes N and starts N+1, the sealer waits on r3. Per-shard incremental roots aligned with the execution lanes' account ranges. The sealer's two ordered tries on two cores |
| Receipts and the RPC store | Receipt-log encoding ~0.4 on the validator's thread; the RPC store's decode and compression 3.44 on L at 2,500 MHz (ARCH's profile). The JSON-RPC block store keeps 0.46 KB/tx for the whole phase (ALLOC, 68355a9a..b1720276): 27 GB per minute at 1M. Block store writer 0.36-0.38 in its own process (TL_BS_W=1, 88e77ad, N=3) | inside block build | 0 / **1.0** / 1.0 | Receipts as fixed result cells, encoded on read in the RPC process; the store bounded by bytes, not blocks; a word-speed checksum in the block store |
| Block build, seal, finalize | Seal 0.7 on L (SCHED; 1.19 at e95b0a5); finalize ~0 since its second decode left (1.20 at e95b0a5; SCHED). ARCH's profile at 0d54265d still shows finalize 1.27 and seal 1.05 on L at 2,500 MHz | 0.05 / 0.5 / 0.55 | 0.05 / **0.5** / 0.5 | A sealer process builds the block from the XR refs and result cells and seals once r3's root arrives; the raw bytes are concatenated once and shared with broadcast and the block store |
| Consensus and propagation | Broadcast 0.12 on L; consensus, poll and feed ~1.9 of L's thread (2026-11-29 split). Networked (AWS, W6 netprof): ~1.9 on the consensus thread, 0.75 of it the cipher. ARCH's profile (one validator, no peers): consensus 0.18, np_poll 0.75, framing 0.13 at 2,500 MHz; propagation is not measurable on one box | 0.2 / 1.5 / 1.7 | 0.1 / **0.5** / 0.5 on one box | Per block only on L. On one box consensus is loopback; across machines short ids in block parts and the cipher on a pool (ENGINE.md 10.6) |
| Validator import (verify) | **Not measurable today**: xe_box.sh verify exits 62 in genesis synthesis before block 1 on every xe chain (468aef0b); the verifier fix is ADMIT's priority 1. Sequential import on AWS: 14.7-14.9 (netbench_gap.md). ARCH's profile: a full validator imports a tip20-shaped chain at 35.0-35.4 us/tx at 2,500 MHz (~30-32k tx/s, N=2, all roots checked) | 1.0 serial | 1.0 serial, ~7 parallel on its own box | The follower runs the execution lanes, r3 and a root compare; transactions it admitted from gossip are already recovered, so recovery is not paid twice. On the bench box verify runs after the load and is not in the 48 threads |
| **Total** | **L 7.3 serial; node 62 core-us/tx** at 47k (be06ba86, N=3, chain not import-verified); ~72 at 2,500 MHz (0d54265d, ARCH's profile) | L 0.27 + 0.73 reserve; 22.4 core-us; ~24 cores | **~0.5 serial + 0.5 reserve; ~20 lone-core us/tx, ~20 of 24 cores (~32 of 48 threads at the SMT estimate)** | |

Where xe in memory differs from ENGINE 10.1:

- **No cold tier.** Device reads, the stager, the WAL and merges are not in xe in memory: ~3.3 of ENGINE 10.1's 22.4 core-us/tx at 1M do not apply. Admission still makes the keys of every transaction resident before it is ready, but resident means xe's arenas.
- **The box.** ENGINE 10.1 assumes a box with >= 32 physical cores for 1M. xe's milestones are on the bench box: 24 cores / 48 threads, so ~30 lone-core us/tx at the SMT estimate, against ENGINE 10.1's 22.4. xe's ~20 fits with ~1.5x headroom only once the front workers reach 3 us/tx.
- **Admission.** xe admits in the consensus process today (0.24 us/tx beside L's steps), not in disk3's split mempool process (17.5); its 1M budget is 0.5, sharded.
- **Roots.** No cold tier under r3 means r3's bench cost (3.4-4.0) is the node's; the sealer's roots are counted separately (1.2).

### The top gaps, by factor

1. **L, the serial path: 7.3 -> 0.7 us/tx, 10x** (7.3x to the 1 us cap). Today L alone caps the node at ~137k tx/s at 100% busy and ~96k at 70%. At 110,064 landed (SCHED, verified, past 1812e072; ~113k by P lines) L is 86-91% busy at 7.3-7.7 us/tx: build 4.05, finalize 3.23, of which ~2.9 recomputes what L or admission already had. SHARD's unverified 105.7k with admission in its own process (TL_XE_ADM_PROC=1, 4619a824, N=1) ran L at 90% busy and 7.9 us/tx serial: L is now the bound. The verified 105,257 at 519fa95a confirms it: at 150k offered L's build takes ~130 ms of a ~250 ms cadence (exec 97-100 ms, of which the root 41-46; seal 25-27). What leaves: fill (~0.6, prefetched a block ahead), emit (~0.7, to the execution lanes and the apply process), the root wait (0.69, deferred root), seal (0.7, to a sealer), consensus, poll and feed (~1.9, to their own thread), and records and the kernel (~0.3, to the execution lanes). Owners: SCHED (TL_XE=4, docs/engine/xe_shard_exec.md, in progress), ROOTS, ADMIT, IFACE.
2. **Front-end ingress: ~21-27 -> 3 us/tx without recovery, 7-9x.** One transaction per HTTP request costs ~10-13 us of kernel time on its own. At today's cost the fronts take 21-34 cores at 1M. Owners: SHARD (JSON-RPC batches of 64 vs 1), TPC (io_uring multishot vs epoll, zero-copy receive).
3. **The nonce ring: 3M entries / 10 s windows = 300k, 3.3x short of 1M** (1.7x short of 500k). Owner: CONS (windows <= 3 s, or a larger ring). txgen's window is settable since 030817d0 (TXGEN_VALID_SECS).

Named floors and blockers that are not factor gaps:

- **The block's byte cap and cadence.** An 8 MiB block holds 31,890 tip20 transactions; at today's ~0.33 s interval that caps the node at ~94-100k, whatever L costs (CONS, section "TigerBeetle's ideas against the 1M design"). Past it, blocks are cut when full and the propose is pipelined (execute ahead, finalize and seal off L); 1M at 8 MiB blocks needs ~31 blocks/s. LAT50's 200k and 250k runs at 29a20b37 refine this: blocks are cut at ~27.5k transactions by L's build deadline, not the byte cap (0 of ~660 blocks at 8 MiB; the cap would bind at ~30k, ~280 B a transaction), at a 265-268 ms cadence with L 87-88% busy: L, at ~8.2 us/tx (build 4.9: exec 3.7, of it the root 1.66, seal 0.98; finalize 3.24), caps landed tx/s at ~103k. Finalize (88 ms a block) is now as large as execution without the root: the next lever after the build.

- **Sender recovery** at 7.1-7.3 us/tx is 7.2 cores at 1M on every validator: a third of the parallel budget. Owner: SHARD (recovery parallel across admission shards, batches kept full).
- **Verification.** No xe row is verified yet; every milestone waits on the verifier fix (ADMIT).
- **The RPC store's memory.** 0.46 KB/tx kept for the whole phase is 27 GB per minute at 1M; it must be bounded by bytes (ALLOC, with the harness reading only what it checks).

### ARCH's profile of the scoreboard config (0d54265d)

Measured to fill the cells nobody had a number for. One m4-metal-large in FRA2, main 0d54265d, the ~78k config (TL_XE=3 TL_XE_SRC=1 TL_FULL_R3=1 TL_PAR=0 TL_WARM_BUILD=0 TL_XE_ACCTS=262144 TL_RPCW=6 TL_RPC_HOLD=110000 TL_POOL_PENDING=120000 TL_NETPROF=1, MEM_CAP=24G, CPUS=0-7, 150k offered, bloat1gf), N=3. Each run: a system-wide perf record -F 999 -g on CPUs 0-7 for 10 s in steady state, every process's utime + stime from /proc over the same window, us/tx = process CPU / landed transactions in that window (P lines), split by each process's own perf samples. Medians [range].

Two caveats make this a profile of shares, not a scoreboard row:

- **The box's clock was capped at 2,500 MHz** on CPUs 0-7 (acpi-cpufreq, scaling_max_freq 2.9 GHz; raising it had no effect), against 4,040-4,070 MHz in every other bench-box row. Absolute us/tx are ~1.6x what a normal box gives *(est., by clock ratio)*; the shares stand. Landed 34,522 [34,407-34,748]. xe_box.sh gate reported the 2,500 MHz before the runs; a run on such a box is a profile, never a row.
- **The bundle was packed without FULL_R3=1** (xe_box.sh pack does not set it), so r3's workers did nothing and the state root ran inline on L (store/mpt_mem.tl st_root_mm). The root row below is the inline root's cost, not r3's.

Verify failed in all three runs before importing a block (sx_validator: fail 62, right after the state files' root is read), as at 468aef0b.

| Process: stage | us/tx at 2,500 MHz | Notes |
|---|---|---|
| **L (consensus process): total** | **25.53** [24.81-25.67] | 0.94 core: saturated (NETPROF idle 37-49 ms in 20 s) |
| L: state root, inline (no r3) | 7.38 + 0.79 unattributed keccak | 42% keccak |
| L: receipts and RPC store (rpc_after_block: rs_decode, lz_*) | **3.44** [3.21-3.52] | on L, serial: not in the 2026-11-29 L split |
| L: emit (xe_hot_put, st_put_slot) | 2.38 | |
| L: admission (xe_adm_one: dedup, balance read, hot queue) | **2.23** [2.16-2.35] | 40% keccak (xsn_bal_read, xe_adm_hot) |
| L: intake (node_intake, xin_drain), main loop, np_poll, consensus | 1.88 + 1.10 + 0.75 + 0.18 | ~70% of intake and loop time is kernel (clock_gettime, getrusage, poll) |
| L: exec (fill, ring_need, kernel, keys) | 1.35 | xe_tx itself ~0.1 |
| L: finalize (vt_fin_ovl: block decode, overlay, commit) | 1.27 | |
| L: seal (xe_seal_block) | 1.05 | |
| L: receipts and tx tries in imp_execute | 0.85 | 68% keccak |
| L: block store (bs_put, bs_sum; TL_BS_W off) | 0.51 | |
| **Front workers (6): total** | **45.55** [42.23-46.09] | 1.68 cores, ~0.28 each |
| front: syscalls | **16.61** | sendto 11.05, epoll_wait 3.98, recvfrom 1.47: the per-transaction answer is the largest item |
| front: secp256k1 recovery | ~18.7 (13.61 attributed + 5.05 JIT without a caller) | ~11.6 at 4,050 MHz *(est.)*, above 7.1-7.3 at full batches of 256: batches are not full at this rate |
| front: HTTP, JSON, hex, RLP, answers | 5.24 | |
| front: kernel entry, faults, irq; clocks | 2.95 + 0.70 | |
| front: keccak; rings | 1.13; 0.18 | |
| other processes (2 rcw pollers, idle helpers) | 0.96 | |
| **Whole node** | **~72.0** | 2.65 cores at ~36.8k tx/s in the window |

**Validator import** (verify blocked, so scripts/node-build/bench.sh CHECK=1 TXG=1 ACCOUNTS=20000 PER=8 FEED=20000 VALID=25 TASKSET=0-7, same box and clock): a STATE_FILES=full validator (default TL_FULL_R3, TL_PAR=0) imported 160,000 tip20-shaped transactions in 7 blocks from genesis, every root checked (all_ok=1). Execution 35.03 / 35.44 us/tx (N=2), 20k-transaction blocks in 623-669 ms (~30-32k tx/s), root 4.47 us/tx; with senders recovered beforehand (PREWARM=1, N=1) 29.04 us/tx. A 20k-account localnet, not bloat1gf: the same transaction shape, not the scoreboard's chain. At ~22 us/tx *(est. at 4,050 MHz)* the full validator imports ~45k tx/s: verify of a 1M-tx/s chain takes ~20x its load's time, and a follower cannot keep up past ~45k until the xe verify path (lanes, r3, root compare) exists.

What it changes in the model:

- **L carries more than its 2026-11-29 split showed**: the RPC store's decode and compression (3.44, ~2.1 at 4,050 MHz *(est.)*) and admission (2.23, ~1.4 *(est.)*, not the batch's 0.20) are on L in this config. Both leave L at 1M: receipts as result cells (TigerBeetle row 19) and admission in its own processes (row 16).
- **The front's largest item is sendto** (11.05 of 16.61 us/tx of syscalls): one HTTP answer per transaction. Batched requests (row 14) cut it by the batch size.
- **Recovery is ~1.6x its full-batch cost** at this offer *(est.)*: keeping batches full is worth ~4 us/tx of front CPU before any new code.

### ADMIT's per-process split (superseded until rerun past 1812e072)

Bench box, 24G, load.sh tip20 150k, bloat1gf, binaries before 1812e072; the verifier was a plain STATE_FILES=full validator without r3, all_ok on all six chains. xe (TL_XE=3 TL_XE_SRC=1, 4 r3 workers, TL_RPCW=8) 80,551 / 81,291 / 81,301 tx/s against the full node's 36,784 / 37,531 / 37,550.

| Arm | Node CPU per tx, cores | Front workers | Consensus process (L, admission, RPC) | r3 workers |
|---|---|---|---|---|
| 2 front workers, ~48.5k (c6412a3a) | 35.7 us, 1.75 | 10.3 each (~20.6 in all; ~1/3 kernel, the loopback answer) | 7.9 (38% busy) | 3.4 each |
| 6 front workers, ~72k | 43.7 us, 3.2 | 4.7-5.6 each (~31 in all; 0.34-0.41 core each) | 7.7 (56% busy) | |

Intake in user space (offline, box): xe_fe's parse 1.16, four keccaks 0.44, recovery 7.3; admission 0.20 (batch) + fin 0.04. Landed tx/s was bound by answer latency x requests in flight while admission ran between L's steps; SHARD's admission process took the answer's p50 from 516 ms to 0.6 ms on a Hand.

### The admission process on main (SHARD)

326484ca puts xe's admission in a process of its own and 29a20b37 makes it the default (TL_XE_ADM_PROC=0 keeps the old path in the consensus process). Verified A/B at 519fa95a (the same code on 688a339e), 150k offered, 24G, m4-metal-large, every chain all_ok, TL_RPCW=8: off 80,642 / 79,840 / 80,257, on 106,103 / 105,462 (N=2); LAT50's TL_RPCW=6 N=3: 105,257 against 79,035. L is 86% busy in both arms, at 7.9 us/tx with the process against 10.3 without: the old path spent its time polling, with a pace wait of 235 ms a block against 3-6. This is TigerBeetle row 16 (order requests as they arrive): adopted.

LAT50's stage costs at 519fa95a with the admission process (gate 4,060 MHz, 150k offered, 24G, N=3, verified): L's build takes 130-132 ms per 27.5k-transaction block, 4.8 us/tx serial (exec 3.6, the state root 1.6 with 4 r3 workers, seal 1.0); the cadence is 242-246 ms with L busy back to back; the whole node uses 90-95 us/tx of CPU on CPUS=0-7; landed 107,656 / 108,138 / 109,273 by load.sh (a second set of runs; the third verified 100k row). At 50k offered the answer's p99 is 2.4-3.0 ms, against 72 ms with admission between L's steps.

### The disk tier and the second box, at X-M4's settings

Same-box comparison (W8, docs/REAL_STATE.md "xe over disk3 against xe in memory at X-M4's settings", ede2aebc; main 8202b934, AMS, gate 4,059-4,060 MHz, N=3 interleaved; scope: lone validator, tip20 hot shape, two tokens, pathUSD fees, bloat1gf, 60 s cold):

| Arm | Landed tx/s | Interval; build (exec / root / seal) | L, us/tx | Verifier |
|---|---|---|---|---|
| xe in memory | **109,204 [103,277, 109,204, 110,054]** | 236-242 ms; 132-134 ms (99-102 / 46-50 / 25-26) | 7.36 | full validator, and an r3-free full validator: all_ok 3 of 3 each |
| xe over disk3 | **78,987 [78,695, 78,987, 79,060]** (-27.7%) | 322-326 ms; 194-202 ms (150-156 / 25-27 / 38-42) | 12.07 | disk3's own replayer only (a self-check, not a verification) |

The disk tier costs L 4.7 us/tx: the ring and seen fill +1.61, staging for the stager +1.06 (0.29 page faults a transaction, most of L's 1.55 us/tx of kernel time), block begin +1.05, finalize and commit +1.03, the record table's version chains +1.85 (docs/engine/xe_d3_budget.md).

Two-box load (the bench, 7bd43d54; bfebaec0, two m4-metal-large in AMS on 10 GbE, gate 4,054-4,071 MHz, 150k offered, N=3 alternating, all_ok 6 of 6 by a full validator without r3): txgen on the node's box 104,135 [103,356, 104,135, 104,381], 62-63 us/tx of node CPU; txgen on a second box 102,704 [97,111, 102,704, 103,683], 56-60 us/tx. At 150k both arms are bound by the node: off-box txgen reaches 2% more of its offer and the node spends 7-10% less CPU a transaction, but landed tx/s moves less than its spread and block p50 rises from ~255 to ~308 ms. Off-box txgen is for the rows that need more offer than the node's box can generate: 200k and up.

### SCHED: the leader at 110k landed, and TigerBeetle's one core measured (past 1812e072)

**The leader at ~113k** (main 386fc444 + 4619a824, TL_XE_SRC=1 TL_XE_ADM_PROC=1 TL_RPCW=8 TL_XE=3 TL_FULL_R3=1 TL_FULL_R3_W=4 TL_BS_W=1, 24G, bench box, N=3, every chain imported all_ok; docs/REAL_STATE.md "xe leader at ~105k: build vs finalize", 068a535e). Landed 109,266 / 110,522 / 110,064 by load.sh over the whole phase (113.1k / 114.3k / 113.7k by P lines, which the milestone table does not use); L 7.3-7.7 us/tx of CPU, 86-91% busy.

| L's stage | us/tx | Owner |
|---|---|---|
| **Build** | **4.05** (+ r3 wait 0.87 off CPU) | |
| x3: fill 0.52, emit 0.44, prep 0.36, keys 0.15, kernel 0.09, r3 early stream 0.08 | 1.64 | SCHED |
| receipts root on L | 0.69 | ROOTS |
| seal: rewind to the committed head 0.32, tx root 0.32, ovl_seal 0.19, block assembly 0.12 | 0.95 | ADMIT |
| receipts 0.14, overlay open at the parent 0.11, broadcast 0.12 | 0.37 | ADMIT |
| **Finalize** | **3.23** | |
| the RPC store's keep (node/rpc.tl rpc_after_block): the block decoded twice 0.68, every tx re-encoded 0.47 and keccaked for its hash 0.48, logs staged 0.41, copies and the tx index 0.26 | 2.30 | ADMIT, ALLOC |
| mempool removal: vt_fin_ovl decodes the block again 0.34, mp_txh re-hashes every tx 0.13, mp_include 0.14 | 0.61 | ADMIT |
| ovl_commit | 0.17 | ADMIT |

L decodes each block three times at finalize and hashes each transaction three times (tx root, RPC store, mempool). About 2.9 us/tx of finalize recomputes what L or admission already had; fed from the XR record (its tx hash, raw bytes, x3's result cells and logs) or moved off L, L would be ~4.8 us/tx. This is TigerBeetle row 4's "decode once" at the block level, and the next cut toward gap 1.

**TigerBeetle's one deterministic core, measured** (docs/engine/xe_tigerbeetle.md, 6bb04525 and 75f23dc1; bench box at 4.03-4.13 GHz, main 386fc444, N=3 interleaved; scripts/engine/xe_tb.sh kern, par, node, tb):

- **One core for the hot shape: adopt.** The serial kernel is 84.9 / 109.5 / 157.8 ns/tx at 20k / 1M / 10M accounts: 6.3-11.8M tx/s on one core.
- **Account shards for the hot shape: reject.** xe_par_block on tip20 20k-tx blocks: P=6 1.89-2.17x at 2.8-3.2x the core time, P=8 1.37-1.74x, P=12 2.10-2.42x at 5.0-5.7x; barriers grow with the block. Shards stay for the general segment (footprint scheduling), where execution nears 1 us/tx.
- **TigerBeetle's own replica** (0.17.9, one core, defaults, same box): 471k / 350k / 249k transfers/s at 10k / 1M / 10M accounts, 1.90 / 2.52 / 3.28 us of replica CPU per transfer at 81-89% busy. One core holding the state machine and its storage is 2-4x short of 1M/s on this CPU; only the state machine fits.
- **Decision** (SCHED, docs/engine/xe_shard_exec.md option A): at 1M, L keeps ordering, the kernel and x3's bookkeeping (0.2-0.4 us/tx, a 2.5-5M tx/s ceiling). Roots and the r3 wait, emit, seal and finalize, keys, the block store and consensus bookkeeping leave L for pipelined stages split by key hash. So the execution row's lanes above apply to the general segment only: for the hot shape, execution stays on L, and its parallel 1.5 us/tx becomes the pipelined stages' share.
- **Node CPU at 1M**, projected from the 150k profiles: ~30 cores, mostly intake (24 us/tx of front-worker CPU). A projection, not a 1M run.

### Not covered yet

- The general segment: public-mix's ~9% of transactions that are not the hot shape. On the serial segment they would take the whole reserve by themselves (9% x ~5 us = 0.45 us/tx); at 1M they need footprint scheduling (section 3).
- Measured SMT factors per stage, and a whole-node per-process profile at the current head and ~78k (ARCH, next box run).

## The workload xe is measured on (IFACE)

Two loads, both through scripts/storage/load.sh against the same bloat datasets as the reference (bloat10gf, then bloat75gf):

- **tip20** (txgen's tip20 preset, both phases): the hot shape alone, a 0x76 transfer of pathUSD or AlphaUSD on an expiring nonce. This is the throughput axis the kernel targets.
- **public-mix** (txgen's realistic preset, `PRESET=public-mix PHASES=cold`, one pipeline): the realistic mix. Its gas shares come from mixw.py's count weights, since tempolang's RPC has no eth_simulateV1. Its setup deploys vault and zone-portal fixtures, so it runs once per node.

Measured composition of public-mix (bench box, bloat10gf, 50k offered, a3b1e341, both arms; docs/REAL_STATE.md 27d669bc):

| Template | % of txs | % of gas | xe tier |
|---|---|---|---|
| transfer (TIP-20 transfer) | 35.5 | 26 | hot shape |
| transfer_memo (transferWithMemo) | 55.5 | 43 | hot shape once the memo form lands (SCHED, ADMIT) |
| mint | 1.3 | 1 | general, footprint depth 0 |
| mpp_open_only (MPP channel open) | 3.7 | 14.3 | general, footprint scheduling |
| zone_deposit | 2.3 | 7 | general, footprint scheduling |
| zone_withdraw | 0.4 | 1.9 | general, footprint scheduling |
| vault_deposit | 0.7 | 4.5 | general, footprint scheduling |
| vault_withdraw | 0.5 | 2.6 | general, footprint scheduling |
| **total** | 100 | 100 (82.5k gas/tx) | ~91% of txs hot |

Included tx/s on that run: Rust 1.19.0 4,875 / 4,600, disk3 5,218 / 5,209. Both arms are capped by txgen's default --max-pending, so the next row runs --max-pending 0.

About 2.3% of transfers reverted in both arms. That was a harness artifact, not a property of the mix. load.sh gave txgen the dump's file size as --bloat-mib, and txgen sizes its existing-recipients pool from that. The file also holds the filled 3M-entry nonce ring (366 MiB) and chunk headers, so ~3.5% of recipients lay past the dump's holders at zero balances. Their 0 -> x TIP-1060 credit (245,000 gas) pushed plain transfers to the 300,000 gas limit and memo transfers past it: 3.5% of recipients x 61% memo share = ~2.1% of transfers, plus the extra gas in the 82.5k/tx. load.sh now derives --bloat-mib from the dump's holder count. Runs before that fix overstate gas per tx and include those reverts; reruns after it should show ~0 transfer reverts.

## 1. Where 100k is won: the per-transaction cost model (SCHED)

Status: v0, 2026-11-28. Every measured row cites the benchmark and the commit it ran on; rows marked *(target)* are budgets, not measurements. Box: m4-metal-large (EPYC 9254, CPUs 0-5 share one L3/CCD, 6-11 the next), governor performance, 4.04 GHz all-core on CPUs 0-7 under load (scripts/engine/hwinfo.sh plus memlat's clock check), 1,536 reserved 2 MiB hugepages, shmem THP off, main e65bdd2, N=3 interleaved, medians.

**Main finding.** The whole hot-shape kernel (TIP-20 transfer + fee + expiring nonce, every check and write, on struct-of-arrays state) costs **103 ns per transaction on one core** at 20,000 accounts and 127 ns at 1,000,000 (xe_kern.sh, prefetch 8, hugetlb; 1,009 instructions/tx by ALLOC's perf count). That is 1.3% of one core at 100k tx/s and ~50x under the 5 us execution budget of docs/ENGINE.md section 4. So the serial execution kernel is not where 100k is won: the time is in what surrounds it (intake and admission, today ~58 us/tx; the state root, ~5 us/tx of worker CPU; getting values into and out of the kernel's columns; receipts and seal), and the design job is to keep those off the serial chain and cut their CPU, not to parallelize execution.

| Stage | Where | CPU us/tx | Serial us/tx | Basis |
|---|---|---|---|---|
| HTTP, JSON, hex, RLP decode, hashes (front workers) | xe_fw_* (ADMIT) | today 40 (13 of it system time); **10 (target)** | 0 | docs/engine/xe_intake.md 1a, in-memory node at 150k offered, main 8e72567f |
| Sender recovery, 8-lane IFMA batch | front workers | 7.1 | 0 | measured, batch 256 (docs/ENGINE.md 8); one per tx, never again downstream |
| Admission: dedup, seen, fee and conservative balance check, index lookups | xe_adm_* (ADMIT) | today 9.5 (mempool process); **1.5 (target)** | 0 | xe_intake.md 1a; account index lookup 19 ns pf16 at 1M accounts (32 B cells, ALLOC); seen op 45-64 ns; balance column RMW 14-17 ns (table 2) |
| Leader: pop refs, intern kids | xe_sel_*, xk_intern | **0.06 + 0.3 (target)** | same | lead's budgets; key-table probe ~20-30 ns prefetched (table 2) |
| **Execution kernel** | xe_kern.tl xe_tx | **0.103 (20k accounts) / 0.127 (1M)** | same (or sharded, section 3) | **xe_kern.sh, e65bdd2, table 3** |
| Keccak still needed per tx | intake (replay hash), L (seen slot key) | 0.063 for the seen slot key | 0.063 | xe_kern.sh keccak set=seen way=8; the other slot keys are per account (cached) or per ring position (hashed ahead) |
| Write-set emit (one 40 B entry per final key) | shards, L | ~0.05 | ~0.05 | ~6 keys/tx at the 40-instruction budget; SPSC record handoff 8.5 ns within a CCD (table 4) |
| State root (r3, streamed, deferred) | r3 workers | 4.7-5.6 | 0 | docs/engine/r3.md: R=8, 40k tx per 400 ms block, worker CPU without bloat / 10 GiB / 100 GiB shapes |
| Receipts, bloom, receipts root, tx root, seal | sealer (xe_seal_*) | today ~0.9 on the box; **0.8 (target)** | 0 | docs/engine/exec_iface.md "Receipts, bloom and roots" (~2.6-2.9 on a Hand, ~0.9 on the box) |
| Finalize, consensus, broadcast | L, consensus | **~1.5 (target)** | ~1.5 | docs/engine/budgets.md targets (finalize 1, broadcast 0.2, consensus ~0.3-0.8) |
| Handoffs between pinned processes | rings, barriers (TPC) | ~0.1 | ~0 | 64 B records: 8.5 ns within a CCD, 35 ns across (B >= 64); an 8-process barrier 0.57 us per block (table 4) |
| **Total** | | **~28 (target)**; ~87 today | **~2 (target)** | |

At ~28 us/tx the node needs 2.8 of its 8 cores at 100k tx/s; the serial chain of ~2 us/tx caps the leader near 500k tx/s. Measured today, the two items that break 100k are both outside execution: **intake + admission (~58 us/tx, must reach ~12)** and the per-block serial path of the current node (select, execute through the generic store, root, seal, finalize: ~28 us/tx on the validator thread, xe_intake.md 1a), which xe replaces by gather -> kernel -> write set with roots on r3's workers.

**X-M1 (measured, main 6bab3e5, bench box, N=3):** the kernel inside the offline builder (gather the run's values from the node state into the kernel's columns, run xe_tx, write each final value back once) takes the builder's exec window from 5.34 to **1.64 us/tx** on txgen's tip20 shape (3.26x; gather 0.68, kernel 0.17, write-back 0.20, the rest the import's loop and receipts), with chains byte-identical to the serial builder (docs/REAL_STATE.md "xe X-M1", docs/engine/xe_m1.md). In the node, gather moves to admission and the cold tier, write-back to the write set (xe_st.tl) streamed to r3 and the store, so L keeps the kernel's ~0.1-0.2 us/tx.

**End to end (measured, bench box, MEM_CAP=32G diagnostic):** with the kernel in the node, txgen tip20 at 150k offered lands 39.9-40.2k tx/s with TL_XE=1 and 43.8-44.7k with TL_XE=3 (main c1eaf09, r3 off, N=3, load.sh), and ~52.7k / ~55.9k with r3 roots (354a3559, N=2, node P lines), against the in-memory full node's 31.8-32.2k (40.1-40.7k with r3). 99.9% of transactions run on the kernel under TL_XE=3; L's exec window is then 7.5 us/tx including the root wait, of which the kernel is ~0.2: the rest (the per-block seam into imp_execute, receipts, the r3 wait, select, seal, finalize) is the next target (docs/REAL_STATE.md "xe e2e").

**L's split under TL_XE=3 + r3 (measured, bench box, N=3 interleaved, 2026-11-29):** per landed tx at ~59k tx/s (~18k txs a block), L's exec window is 5.33 us: records 0.79, fill 0.04, kernel and keys 0.38, emit 1.54 (state-table inserts; receipts 0.26), the seam's per-block rest 0.02 (~0.4 ms a block: skipping imp_execute for an empty general segment would save at most that), roots 2.56 (receipts root ~0.7, r3's stream and wait ~1.8); around it feed 0.25, seal 1.19, finalize 1.20, broadcast 0.12, and consensus, poll and intake on the same thread (~1.9 of its 8.7 us/tx of CPU). L is ~50% busy at this load: intake, not L, bounds landed tx/s. Streaming the hot segment's records to r3 as they are written (ba4fcf3) takes the exec window to **4.49** (roots 1.50, r3 wait 0.78) and the build window from 6.85 to 6.02 us/tx, CPU unchanged. Toward ~5 us/tx in all: emit's inserts, keccak (17% of L's CPU), the r3 wait, seal and finalize's second decode (docs/REAL_STATE.md "xe leader (L) split"). Prefetching the slot-table cells of the nonce slots L reads and writes (the ring fill and emit: st_ps was ~15% of L's CPU, nearly all of it the first cell's load), and hashing each ring slot key once, took emit from 1.68 to 1.40 us/tx, the ring and seen fill from 0.99 to 0.81 and the exec window from 5.38 to **4.82** (bench box, N=3 against N=5 base runs on 4f41a7f): L's CPU 9.02 -> 8.58 us/tx (docs/REAL_STATE.md "xe leader (L): emit and the ring fill prefetch").

**Admission's account indexes as the kernel's (measured, bench box, N=3 interleaved, main fe2081d, 2026-11-29):** with xe's intake (TL_XE_SRC=1) the kernel's per-account columns, x3's account cache and xi's per-account records are indexed by admission's account index (xe_aix.tl) and its token ids are admission's columns (xe_adm_tcol), so x3_prep keeps an admitted record's indexes and columns instead of mapping them through xi's own index (two xi_get probes and two xi_tokid scans a transaction; xe_idx.tl xi_ax). At MEM_CAP=24G: records prep 0.134 -> **0.061 us/tx**, 271 -> 109 instructions a transaction in x3_prep, x3's fill 0.756 -> 0.634, L's CPU 7.45 -> **7.31 us/tx**, landed tx/s unchanged (49.6-49.8k, P lines). xi's own index stays for the v0 feed and the offline builder (docs/REAL_STATE.md "Admission's account indexes as the kernel's"). Under TL_XE_SRC=1 TL_XE=3, main's first hot block fails REF (E_GAS_SUM: the head's facts are published before the gas table is set) and the RPC gives the hot segment's senders as zero; both are open (same section).

**The block store off L (measured, bench box, N=3 interleaved, main 88e77ad, 2026-11-29):** TL_BS_W=1 forks a block store writer (net/bstore.tl bs_wstart): L only copies each finalized block once into a shared ring (8 bytes at a time) and indexes it; the writer sums and writes it. rv_store's copy is word-sized too. L's CPU 9.03-9.20 -> **8.16-8.20 us/tx** (-0.94), bs_* + rv_store 9.6-9.9% -> 0.4-0.6% of L's samples, the writer 0.36-0.38 us/tx in its own process; landed tx/s unchanged (58.4-59.1k). Default off until disk3's state commit waits on the writer (docs/REAL_STATE.md).

**The ring slots' record handles (measured, bench box, N=3 interleaved, main 87be2ba, 2026-11-29):** with the ring full of earlier hashes each hot transaction reads three nonce values through the node state (its slot, the evicted hash's seen entry, its own seen entry) and writes three. Each ring slot now keeps its record and its hash's seen record as handles (x3_hdl), so emit's slot and evicted-entry writes find their records without a probe; the evicted entries' reads are prefetched, the slots' hashes' kernel cells prefetched as the slots are read, the big table alone prefetched for keys expected there, and the evicted hash's seen key hashed once. Per landed tx: ring and seen fill 0.80 -> 0.65, kernel and keys 0.31 -> 0.26, emit 1.39 -> 1.19 (receipts 0.30), L's exec window 4.73 -> **4.29**, build window 5.64 -> 5.22, L's CPU 6.99 -> **6.58 us/tx** (psamp, perf attached in both arms). L's split now: feed 0.15, records 0.60, ring+seen fill 0.65, cold fills 0.05, kernel+keys 0.26, emit 1.19, roots 1.43-1.53 (r3 wait ~0.8), seal 0.75. Records admitted by xe's intake (TL_XE_SRC=1) skip x3_prep's walk, recovery and hashes (their front worker's): at the scoreboard's MEM_CAP=24G with TL_XE_SRC=1 (630a535 vs 219a75d, N=3) records prep 0.58 -> 0.13, emit 0.80 -> 0.69 (no copy-on-write faults without the mempool process), exec window 5.46 -> 4.78, L's CPU 8.16 -> **7.46 us/tx**, landed tx/s 47,954 -> 49,424 (P lines); there the roots (3.1, r3's wait 2.4-2.5) are L's largest exec item. Left in fill and emit: the lines each transaction touches (the prefetches now wait on misses in flight) and copy-on-write faults once the TL_NOCOW overlay's 2M entries are used (~35 s into a run), which go with the mempool process (docs/REAL_STATE.md "the ring slots' record handles").

**The fill's and emit's lines fetched ahead, guessed ring records (measured, bench box, N=3 interleaved, main 386fc444 past 1812e072, TL_XE_SRC=1, MEM_CAP=24G, 2026-11-30):** what was left in the ring and seen fill and in emit's writes was mostly waiting on lines no prefetch covered (the keys the table prefetches hash, the xi records of the balance write-back, a written record's dirty and journal lines, the kernel seen cells) and, in the first pass over the ring after a start, a slot-table probe for every ring slot and evicted seen entry with no handle yet. Those lines are now fetched ahead, and a ring slot with no handle is offered the record its neighbours' fixed stride and offset predict, checked by st_hint_slot (every guess right on bloat1gf). Per landed tx: ring and seen fill 0.552 -> **0.333**, emit's state writes 0.425 -> **0.351**, exec window 4.12 -> 3.76, L's CPU 7.66 -> **7.42 us/tx**, landed tx/s 58.3k -> 59.7k. L's exec window is now ~3.8: records 0.05, ring and seen fill 0.33, cold fills 0.05, kernel and keys 0.25, emit 0.64 (receipts 0.28), roots ~2.4 (r3's wait ~1.8); seal 0.71 outside it (docs/REAL_STATE.md "The fill's and emit's lines fetched ahead").

## 2. The execution kernel (SCHED)

Code: [src-tl/xe/xe_kern.tl](../src-tl/xe/xe_kern.tl) (checked: every function @total, no @trusted), its shape and semantics in [docs/engine/xe_kernel_shape.md](engine/xe_kernel_shape.md), bench and check in src-tl/xe/drivers/xe_kernbench.tl and scripts/engine/xe_kern.sh, CI check tests/xe_kern (13 groups, ~40 assertions, four mutants caught: a gas constant, the backward-shift delete, the pointer wrap, the fee debit before the transfer check).

One admitted transaction runs every check first, reading only, and writes only once its outcome is known, so a rejected or general-path transaction leaves the state untouched. No allocation, no hashing: every slot is a cell found by an account index, a token column or the replay hash. Writes: 8 distinct slots per transaction when the transfer token is the fee token, 9 otherwise; the fee manager's balance, collected_fees and ring_ptr coalesce to one write per block (xe_close).

**Table 3: the kernel on one core** (xe_kern.sh, CPU 2, 1,000,000 transactions, ring full so every tx evicts, hugetlb state, e65bdd2, N=3, ns/tx median (range)):

| accounts | pf 0 | pf 4 | pf 8 | pf 16 | pf 32 |
|---|---|---|---|---|---|
| 20,000 | 211.8 (211.1-212.2) | 102.8 (102.6-103.1) | **102.8 (102.7-102.8)** | 104.1 | 104.4 |
| 1,000,000 | 257.7 (256.7-262.7) | 125.0 (124.9-126.0) | **126.7 (126.6-127.9)** | 126.7 | 127.8 |

Parts at pf 8 (differences of medians, switching parts off): 20,000 accounts: record stream and loop 28.3, fee 6.4, transfer 9.5, **expiring nonce 56.7**; 1,000,000: 49.5, 0.1, 10.8, 52.7. The nonce is the largest part: two random seen-table cells per transaction (the new hash, the evicted one). ALLOC measured 8-byte seen cells with the expiry moved to a ring-parallel column at 45.5 ns per nonce operation against 64.0 today (section "Allocation and layout"); that change is in xe_kern.tl since 38f6267: **94.5 ns/tx at 20,000 accounts (was 102.5) and 115.2 at 1,000,000 (was 125.4)**, pf 8, -8% (bench box, the two trees interleaved N=3 on CPU 2, ranges 94.35-94.49 / 115.09-116.12 against 102.37-102.95 / 123.76-125.56; the expected -18 ns/tx was ALLOC's single-op microbenchmark).

Keccak of slot keys per transaction (xe_kern.sh, one core, one at a time / keccak256_many 8-way): the five 64-byte storage keys a transaction touches 990 / 316 ns; the one that cannot be cached or hashed ahead (the new seen slot) 198 / **63** ns; the six secure-trie paths of the written slots 1,189 / 378 ns (r3's workers, not the leader).

Budgets: xe_tx 1,100 instructions/tx (measured 1,009), ~110 ns/tx at pf 8; xe_close per block O(tokens). The lead's starting budget of 2,000 instructions/tx is loose by 2x. Proven (@insns, no @cost, src-tl/xe/xe_kern.tl): the seen probes xe_tx runs read at most XE_SK = 32 cells (@insns xe_seen_kfind 2,300, xe_seen_kput 2,400, xe_seen_kdel 1,600: the node build's bounds at 644dd582, 2,271, 2,380 and 1,570, rounded up; 3,298, 4,038 and 2,276 before 13034ada's codegen), and a probe that reaches 32 cells (about one transaction in 3.6 million at the table's load of 0.36) is finished exactly off the budgeted path by xe_tx1 (counted in the misc word XM_SRUN), so xe_tx's static bound covers every transaction it runs: @insns(9600) on xe_tx (static bound 6,617 in the kernel bench, 9,567 in the node build at 644dd582; 13,307 / 14,675 before 13034ada; measured 1,005 instructions/tx, xe_cg parts=7 less parts=0).

**Codegen A/B** (bench box, CPU 2, the two trees interleaved round by round, N=3 rounds, pf 8, hugetlb): compiler lane 2's general codegen (098cae75) against 1399054: kernel 101.4-101.5 vs 103.8 ns/tx at 20,000 accounts (-2.2%), 122.2-123.1 vs 124.3-124.5 at 1,000,000 (-1.5%); account-index probe and balance-column benchmarks unchanged within 1%. Lane 3's instruction selection (13034ada) reports a further -15.6% / -18.8% (its own box run, N=8); re-baseline on 13034ada or later.

## 3. Parallel scheduling (SCHED)

TL_XE=4, the leader only orders (design, 2026-11-30): one batch core (TigerBeetle-style) or account shards for the hot segment, with receipts, roots and the node state off the leader, the six open questions settled and a cost model at 1M tx/s, in [docs/engine/xe_shard_exec.md](engine/xe_shard_exec.md).

Design: the leader orders a block as [parallel segment][serial segment]. Each shard (a pinned process forked once at startup) owns a contiguous range of account indices. Phase A: every shard runs its own senders' hot transactions in block order against the committed balance less its own earlier debits, ignoring same-block credits (fee payer == sender == transfer source, so every debit of an account is its own transaction's). Phase B: credits are commutative deltas merged by the recipient's owner shard; the expiring-nonce ring slot of position j is ring_ptr + j (known ahead), seen evictions are applied before inserts by the hash's owner; fees are a sum, cumulative gas a prefix sum, the bloom an OR. The conservative check and why the result equals sequential execution byte for byte are in [docs/engine/xe_parallel.md](engine/xe_parallel.md) (IFACE), with the property test (src-tl/xe/xe_ref.tl, src-tl/tests/xe_prop: 2,000 adversarial blocks x K in {1,2,3,8}, 500k in the heavy run). It found that the debit rule alone is not enough: the zero-balance rule (TIP-1060 credits change gas when a balance reaches or leaves 0), three in-segment nonce exclusions and the evictions-before-inserts order are all needed, each shown by a mutant.

Entry points (src-tl/xe/xe_par.tl, X-M2, in progress): xe_ser_block(slab, ns, refs, n, res, ws, out_digest) and xe_par_block(slab, ns, refs, n, res, ws, out_digest) -> 0, or 1 + the index of the first flagged transaction (the builder defers it; a verifier runs the block serially). A block is n u32 refs into admission's pool slab of decoded records (XR, src-tl/xe/xe_rec.tl), read in place; each position's status | gas << 8 goes to its 8-byte result cell in res.

**Why shard at all, given table 3.** At 103-127 ns/tx the serial kernel alone runs ~8M tx/s: for the hot shape, sharding execution buys nothing at 100k and costs handoffs (table 4). xe_par_block is kept for (1) transactions heavier than the hot shape (general TIP-20 and contract calls with exact footprints from the compiler's per-op read/write sets, where execution is microseconds, not nanoseconds), and (2) keeping each shard's columns in its own CCD's cache when the account set outgrows one L3. X-M2 reports P=8 against serial on the same blocks; if parallel loses on the hot shape, the leader runs the hot segment serially and shards only heavy segments.

**Table 4: handoffs between pinned processes** (xe_sys.sh, tl0 / C floor, 64-byte records, ns; e65bdd2, N=3; TPC owns this layer and its write-up, docs/engine/xe_topo.md):

| | same CCD (CPUs 0, 1) | across CCDs (0, 6) |
|---|---|---|
| SPSC stream, per record, batch 1 / 16 / 64 / 256 | 20.0 / 9.6 / 8.65 / 8.48 (C 17.2 / 7.1 / 6.7 / 6.8) | 106.8 / 37.2 / 34.8 / 34.6 (C 91 / 29 / 27 / 27) |
| ping-pong round trip, batch 1 / 256 | 113 ns / 3.76 us | 455 ns / 11.05 us |
| barrier over P processes, spin, P = 2 / 4 / 8 (0-7) | 46.5 / 138 / 569 ns (C 48.8 / 138 / 579) | |
| the same, futex after a 20,000-tick spin | 58 / 173 / 816 ns, 0.01 sleeps per 1,000 | |

Cross-CCD records cost ~4x same-CCD ones, so credit traffic between shards stays within a CCD where it can and is batched per block; two barriers per 20,000-transaction block cost ~0.06 ns/tx.

**Codegen gap (for the compiler swarm).** tl0 against the C floor on the same algorithms (xe_sys.sh): memory-bound loops are within 1.1-1.7x (probe dependent 81 vs 76 ns, prefetched 19.3 vs 11.1 at 1M accounts; balance RMW uniform over 16M pf 8 63 vs 27), compute-bound ones ~3x (balance RMW over 20,000 hot accounts, pf 8: 14.3 vs 4.4 ns; the checked accessors' bounds tests on every load and store). Page faults: 2.19 us per 4 KiB first touch of shared memory, 9 ns after MADV_POPULATE_WRITE, 135 ns per 4 KiB equivalent on hugetlb.

## Allocation and layout

Code: [src-tl/xe/xe_mem.tl](../src-tl/xe/xe_mem.tl) (the startup allocator and the fault meter), [src-tl/xe/xe_sys.tl](../src-tl/xe/xe_sys.tl) (the mmap, hugetlb, populate, mlock, mbind and fault-counter leaves). Test: src-tl/tests/xe_mem.tl (GROUP=xe). Benchmarks: scripts/engine/xe_mem.sh (fault test, seen-table layout, the kernel's lines per transaction under perf), scripts/engine/xe_mem_seen.c, and scripts/engine/xe_sys.sh's probe, bal and fault benches.

### One startup allocator

Every hot table and ring is a region of one shared mapping, planned from the node's config at startup and mapped once before any fork. Nothing on a hot path allocates, frees or grows anything.

1. **Plan.** `xm_plan(id, bytes, align)` gives region id its bytes at an offset aligned to 64 B (its own cache lines) or 2 MiB (its own huge pages). Region ids and their layout owners: XM_R_KERN (xe_kern.tl's state, SCHED), XM_R_RECS (the XR record slab, ADMIT), XM_R_WS (the kernel's write-set buffers, SCHED), XM_R_AIX (the account index, ALLOC), XM_R_KT / KIX / WR / WO / CTL (xe_st.tl's key table, key index, write-set ring, its old values and the control page, IFACE; shards publish their entries on xq rings), XM_R_RING 16-31 (stage rings, TPC).
2. **Open.** `xm_open(opt)` makes one MAP_SHARED mmap of the whole plan: 1 GiB hugetlb pages (XO_HUGE1G), then 2 MiB hugetlb, then plain pages with MADV_HUGEPAGE. It pads the mapping and rounds the base up to the largest alignment, because plain mmap is only 4 KiB-aligned and THP backs only 2 MiB-aligned ranges. Regions with a NUMA node are mbind'ed before the prefault. Everything is then prefaulted with MADV_POPULATE_WRITE and mlocked when RLIMIT_MEMLOCK allows. `xm_report` prints what it got.
3. **Attach in every forked process.** Linux does not copy a MAP_SHARED mapping's page tables at fork. A child's first touch of each page is a minor fault, whether or not the parent prefaulted it: 4 KiB per fault on shmem, 2 MiB on hugetlb. Each worker calls `xm_attach(mask)` (or `xm_attach_all`) after the fork and before its hot loop. Attaching only fills the child's page tables: the pages already exist.
4. **Meter.** `xm_fault_begin` / `xm_fault_end` around each block read getrusage's minflt + majflt. After `xm_fault_warm(w)`'s warm-up blocks, every block must take 0 faults, and `xm_fault_bad` counts the ones that don't. The node prints it in its block line.

The test (tests/xe_mem) runs the real kernel (xe_batch over the steady state: 3,000,000-slot ring full, 20,000 accounts) with the record slab written as a ring, as admission writes it. It fails unless every steady-state block takes 0 faults, both in the process that mapped the plan and in an attached child. It also checks that a child that skipped the attach does fault, and it catches a planted bug: opening without the prefault fails (6 of 8 blocks faulted).

| bench box, e65bdd2e + this change, 16 blocks x 8,192 txs | faults per steady-state block |
|---|---|
| opener, hugetlb (got=1) | 0 (all 14 steady-state blocks) |
| attached child, hugetlb | 0 |
| child without attach, hugetlb | 72 in its first block (one per 2 MiB page touched) |
| opener / attached child, plain shmem (shmem THP off) | 0 / 0 |
| child without attach, plain shmem | >= 254 in its first block (the count saturates) |

### Layout rules

- Struct-of-arrays. Each column is 64-byte aligned and a whole number of lines, so a line holds cells of one column only.
- A shard's slice of a column starts on a line boundary (`xm_split(n, parts, k, g)`, with g cells per line: 4 for 16 B balance cells), so no line is written by two cores.
- CCD locality means which cores touch a line. On the bench box CPUs 0-5 share CCD0's L3 and CPUs 6-7 CCD2's, and all memory is one NUMA node, so placing pages does nothing there. A table one CCD's cores use is partitioned so that only they touch it. `xm_node` matters only on a machine with a NUMA node per CCD.
- 2 MiB hugetlb for every random-access region. Shmem THP is off on the bench box (shmem_enabled=never), so a box run reserves vm.nr_hugepages first. 1 GiB pages are supported but not needed: the plan is under 2 GB and 2 MiB pages already give 0.002 L2-TLB misses per transaction (below).

### Measured (bench box m4-metal-large, governor performance, 4.06 GHz on CPUs 0-7, tempolang e65bdd2e, N=3 medians)

**The kernel's state traffic per transaction** (xe_mem.sh lines: xe_kernbench parts=7 less parts=0 at 3,000,000 transactions, so the record stream and the generator cancel; pf 8, one core, four counters so perf does not multiplex them). 16 B seen cells at 280779d0, 8 B seen cells (594ac0e4) at 881ed5bb, the two trees interleaved, N=3, medians (range):

| accounts | seen cell | pages | DRAM lines/tx | L1 dTLB misses/tx | L2 dTLB misses/tx | instructions/tx | kernel ns/tx (section 2, 4830330d) |
|---|---|---|---|---|---|---|---|
| 20,000 | 16 B | 2 MiB hugetlb | 1.03 (0.84-1.09) | 0.152 | 0.0007 | 1,009 | 102.5 |
| 20,000 | **8 B** | 2 MiB hugetlb | **0.40** (0.19-0.47) | **0.007** | 0.0010 | 997 | **94.5** |
| 1,000,000 | 16 B | 2 MiB hugetlb | 1.42 (1.23-1.48) | 0.340 | 0.0011 | 1,009 | 125.4 |
| 1,000,000 | **8 B** | 2 MiB hugetlb | **0.77** (0.75-0.92) | **0.035** | 0.0014 | 997 | **115.2** |
| 20,000 | 8 B | 4 KiB | - | 5.03 | 0.85 | 999 | |
| 1,000,000 | 8 B | 4 KiB | - | 5.40 | 1.08 | 998 | |

The 8 B cells take 0.6 DRAM lines per transaction off the kernel's state (-61% at 20,000 accounts, -46% at 1,000,000): 0.4-0.8 lines per transaction on the hot shape, well inside the 3-line target. They also take almost every L1 dTLB miss away (0.152 to 0.007 per transaction at 20,000 accounts): the table now spans 32 huge pages instead of 64. On 4 KiB pages the difference of DRAM fills between parts=7 and parts=0 falls inside the noise (page-walk and prefetch fills move between the two runs; some differences come out negative), so only the TLB columns are given there: about one page walk per transaction, against 0.001 on hugetlb. The kernel's region must be on hugetlb. An earlier run of this table (1.45 / 1.85 lines at e65bdd2e) counted five or six events at once, multiplexed and scaled; these replace it.

The rest of a transaction's lines is the record stream (a 256 B XR is 4 lines, read sequentially and prefetched by the hardware). At 100k tx/s that is ~30 MB/s of DRAM (under 5 lines x 64 B x 100k), under 0.1% of the box's 47 GB/s: the cost of a miss is its latency on the serial path, not bandwidth, which is why every table is probed in prefetched batches.

The fault test on the same box (xe_mem.sh faults, 16 blocks x 8,192 transactions): 0 faults in every steady-state block in the opener and an attached child, on hugetlb and on plain shmem; a child without the attach takes 42 faults in its first block on hugetlb and at least 254 on plain pages.

**The expiring-nonce seen table** (xe_mem_seen.c: the steady state with 3,000,000 live hashes, one operation = delete the evicted hash + look up and insert the new one, 2^23 cells, linear probing with backward-shift deletion, 3.42 cells read per operation):

| cell | what it holds | 1 core, pf 16, hugetlb (ns/op) | 8 cores (2 CCDs) partitioned by hash, pf 16, hugetlb: ns/op per core, Mops/s total | same, 4 KiB |
|---|---|---|---|---|
| 16 B (today) | tag 42 \| pos 22, expiry u64 | 64.0 | 66.1, 89.4 | 69.0, 86.3 |
| 8 B | tag 42 \| pos+1 22; expiry in a ring-parallel u64 column | **45.5** | **47.2, 108.1** | 48.9, 105.5 |
| 4 B | fingerprint 10 \| pos+1 22; expiry in the ring column | 77.5 | 81.6, 74.4 | 85.8, 70.7 |

Moving the expiry out of the cell halves the table (128 to 64 MiB) and cuts the nonce operation by 29% on one core. That is the kernel's largest part: nonce 56 of 103 ns at 20,000 accounts. 4 B cells lose, because the backward-shift delete must read the ring to find each moved cell's home (a 2^24-cell table, 64 MiB, recovers them to 54.2 ns). Proposed to SCHED for xe_kern.tl: 8 B seen cells and a 3,000,000 x 8 B expiry column beside the ring. The expiry is read only for a replay check or at eviction (sequential), never on a probe.

**The account index (address -> u32 idx)** (xe_sys.sh probe, tl, load 0.5, ns per lookup):

| accounts | cell | dep (latency) | pf 16 hugetlb | pf 16 4 KiB |
|---|---|---|---|---|
| 1M | 32 B: the whole address and idx, one line | 81.3 | **19.0** | 20.7 |
| 1M | 16 B: fingerprint + idx, then the address column (two lines) | 96.0 | 56.0 | 60.2 |
| 16M | 32 B | 117.8 | **26.4** | 29.5 |
| 16M | 16 B | 140.2 (4 KiB) | - | 74.8 |

32-byte cells with the full address win 2.9x prefetched: one line per lookup instead of two dependent ones. The production index is [src-tl/xe/xe_aix.tl](../src-tl/xe/xe_aix.tl): 32 B cells (address, idx + 1) in XM_R_AIX, a keyed hash of the whole address as the home (so ground addresses that share bytes don't share homes), load at most 0.5, admission its one writer (xai_insert / xai_insert_many) and every forked process a reader (xai_find / xai_find_many, the home lines prefetched 8 ahead). tests/xe_aix checks it against a model, with ground addresses (0.44 extra cells per lookup at load 0.43) and a forked reader that takes no steady-state fault.

**Balance columns** (xe_sys.sh bal, tl, u128 cells of 16 B, three cells read-modify-write per transfer): with hot senders (20,000 accounts of 16M), pf 8: 16.8 ns hugetlb vs 23.0 ns 4 KiB. Uniform over 16M accounts, pf 8: 62.6 vs 65.9.

**Static instruction budgets** (@insns, tl0c/cost.tl; each the largest static bound over the builds that link the function, the xe test builds and the STATE_FILES=xe node; no `@cost`): a hot probe reads at most 32 cells, so `xai_find` is 1,356 and `xai_insert` 1,398 instructions at worst on the 2ec3a3c7 seed (1,399 on 2bb4cb10, guard folding; 1,407 on 49cb677b) (registers by live range; 779 and 806 on the 644dd582 seed below), and the batches are linear in their size n: `xai_find_many` 69 + 930 n, `xai_insert_many` 62 + 850 n, `xai_homes` 23 + 56 n (each home hashed and its run located once per batch). These are bounds on the 644dd582 seed, where halt paths count nothing; they were 1,349 / 1,407 / 349,886 per 256 before the 13034ada and 644dd582 seeds. The table has 32 tail cells after its cap, so a probe never wraps: the 32 cells from a home are one contiguous 1 KiB span. The loop then reads cells with checked loads against the address's words held in registers, at 38 instructions per cell (22 on the 644dd582 seed), against 78 with a trusted accessor and a compare call per cell. A probe run longer than 32 cells goes to an overflow stash off the hot path: the hot lookup answers XAI_SLOW and the caller asks the stash (`xai_find_slow`, unbudgeted). Each such event is counted (`xai_slow_count`, `xai_over_count`). At load 0.43 none happens in tests/xe_aix, a cap of 4 forces 474 of 28,000 addresses into the stash with every lookup still exact, and at 1M accounts (load 0.48) a few addresses do land there. The fault meter is `xm_fault_begin` 47 + `xm_fault_end` 68 + `xo_faults` 45 per block. Targets: a probe at 80-100 (cost model), so `xai_find` ~120 and a batch ~150 per address.

**Account index lookups on the bench box** (xe_mem.sh aix, src-tl/xe/drivers/xe_aixbench.tl; xe-alloc box, CPU 2, hugetlb, N=3 medians; ns per lookup batched, xai_find_many, 256 a batch; instructions per address by perf stat instructions:u over 4M extra lookups, less the bench's own 72):

| version | hot 20,000 of 1M | uniform 1M | uniform 8M | instructions per address |
|---|---|---|---|---|
| 7e82fccf: home hashed twice (prefetch, lookup), wrapping probe | 14.15 | 25.3 | 34.4 | 287-308 |
| 2e3aa81d: home hashed once a batch, 32-cell cap | 10.07 | 22.3 | 30.3 | 210-231 |
| 272876bd: contiguous run, 38 instructions a cell | 9.62 | 21.7 | 29.2 | 195-205 |
| this change: cheaper keyed hash (42 vs 68), each run's address once a batch | **7.4** | **19.0** | **26.1** | **160-170** |

One at a time (xai_find), hot: 12.9 -> 9.0 ns. At 100k tx/s, with two lookups per transaction (sender and recipient), the index takes 0.2% of one core on the hot shape (2 x 9.7 ns x 100k) and 0.6% uniform over 8M accounts. Batched and prefetched, it is nowhere near a budget's limit.

**Resident memory of the xe node** (the 24 GB cap; Hand, node mode: bench.sh XE_PIPE=1, 80,000 transactions in 20 blocks of 4,000, 20,000 accounts, TL_XE=3; mincore over each region at the end of the run; MiB resident of mapped). None of these regions goes through xe_mem's plan yet (nothing in the node build calls xm_open), so none is prefaulted: residency follows what the run touches.

| region (owner) | before | after | note |
|---|---|---|---|
| xe_src raw cells, XSV_RAWB (ADMIT) | 312.5 of 512 | 39 of 64 | 4 KiB cell per queued tx -> 512 B (ebb00b6c); 64 MiB at a full 131,072-ref pool, was 512 |
| kernel state xe_m, XE_BYTES (SCHED) | 91 of 312 | | seen 64 and exp 24 fully resident (random probes; for TL_XE=3 the real 3M-entry seen set), ring 2.4, balances 0.5 |
| x3 reverse map, X3_RMB (SCHED) | 32 of 32 | 4 at TL_XE_ACCTS=131072 | u32 cells masked to 8 x xi_cap() (e036d3fb): 32 KiB at cap 1,024, 32 MiB at XI_MAX |
| xe_src record slab, XSV_SLAB (ADMIT) | 19.5 of 32 | | 256 B per queued tx |
| xe_idx table, XI_TB (ALLOC) | 15.9 of 16 | 0.5 at TL_XE_ACCTS=32768 | homes are random, so the used part is fully resident: 2 x cap x 8 B; TL_XE=3 honours the cap since e036d3fb |
| xe_idx records, XI_RB | 4.9 of 256 | | 256 B per account seen |
| x3 account cache, X3_ARB | 2.4 of 128 | | |

The xe run of this input sits ~468 MiB above the full node's in tree RSS. The raw-cell cut takes 273 MiB of it at this load and 448 MiB at a full pool, about twice the 0.2 GiB the bench box run missed the cap by.

**The intake's memory** (TL_XE_SRC=1, src-tl/xe/xe_in.tl: no mempool process, so no mirrored state). Everything is mapped and prefaulted in the consensus process, before the workers fork or at its first drain; k front workers (VR_FR_K, default 2-4, at most 16):

| region | where | bytes | prefaulted |
|---|---|---|---|
| account index XM_R_AIX | xe_mem plan, shared | 32 B x (2 x cap + 32) + 128 KiB stash: 8.1 MiB at the default cap 131,072 (TL_XE_ACCTS sets the cap) | at xm_open |
| admission pool XM_R_RECS | xe_mem plan, shared | 2^17 slots x (256 B record + 512 B raw) = 96 MiB | at xm_open |
| footprints XM_R_FP | xe_mem plan, shared | 128 KiB counts + 2^14 x 1 KiB = 16.1 MiB | at xm_open |
| front-worker staging XM_R_FE | xe_mem plan, shared | k x 656 KiB | at xm_open; each worker attaches it (xm_attach) |
| worker rings and arenas | xq (xe_ring.tl), shared | k x (1 MiB ring + 16 MiB arena) | at xq_new; workers attach (xq_attach) |
| ready and fin rings | xq, shared | 2 x 512 KiB | at xq_new |
| admission's and the leader's tables | private globals (xe_adm.tl, xe_src_adm.tl) | pending 8 MiB + debits 16 MiB + seven 1 MiB arrays + leader 2.3 MiB = 33.4 MiB | at the first drain |
| worker buffers | private, per worker | 516 KiB + 256 KiB + 4 KiB | at the worker's start |

That is ~225 MiB at k = 4: under 1% of the 24 GB cap. Measured in tests/xe/in.sh, the xe validator's consensus process is 563 MB RSS and its four workers 50-59 MB each. The full node holds the state twice (validator 363 MB and mempool process 356 MB), and that duplication is what pushed it over the cap.

The admission tables are prefaulted at the first drain, not at xin_role_a. The validator forks its sender-recovery and block-sender workers after spv_start, and every fork leaves this process's private pages copy-on-write. So pages written before those forks faulted again at their first write: about 2 per admitted transaction in the pending and debit tables, measured.

**Page faults under TL_XE_SRC=1** (admission's stats line, "flt proc/xe/fw/fwxe": this process's faults in the last second / of those, inside xe's calls / the workers' since their start / of those, inside their xe flushes). After the first second, xe's own calls take 0 faults in admission, the leader and the workers' flushes (58 at the workers' first batches, then none). The faults left inside admission are its reads of the node's state for seen[replay hash] and balances (xe_seam_node.tl: about 0.5 a transaction, the in-memory store's own pages, outside xe's regions). The rest of the consensus process (consensus, the node's state) takes 20-70 a second idle.

### What this means for the budget

- At 100k tx/s the kernel's state is 0.4-0.8 DRAM lines per transaction on one core (8 B seen cells). Any stage that touches a cell a second time on another core adds a line transfer per touch, so cells are touched once per block by their owner shard and handed on by kid in the write set (xe_state_iface.md).
- Page faults: 0 per steady-state block, enforced by tests/xe_mem. A new region, or a worker that forks without attaching, fails the test.
- Next (ALLOC): xe_st.tl's regions moved into the plan (agreed with IFACE); the node's block line printing `xm_fault_bad`; the zero_alloc mode as the compile-time proof that hot functions don't allocate, adopted once it lands on main.

## Topology and handoffs (TPC)

See docs/engine/xe_topo.md (TPC, in progress); the M0 handoff numbers are in table 4 above.

## State roots, receipts root, transactions root (ROOTS)

Every root is computed off the serial chain and is identical to the reference (r3's DST against store/mpt_mem.tl from scratch every block; tests/xe_seal against the node's own encoders and trie).

```mermaid
flowchart LR
  S[shards] -- slices --> L[L: xw_take]
  L -- "WSR {off, n} per worker per slice" --> R[r3 workers x R]
  R -. "kid -> keccak'd keys, key table" .-> KT[(key table)]
  R -. reveal .-> P[(provider: xe_r3p_mem over the cold tier's tries)]
  L -- "r3_close N; sealer record {N, ws range, XR refs, results}" --> SE[sealer: xe_seal tx root, receipts root, bloom]
  R -- root N --> SE
  L -- block N+1 at once --> L
```

- **Feed** (src-tl/xe/xe_r3.tl, store/r3.tl R3_R_WSR): r3's workers read xe's write-set ring in place. A slot entry carries its r3 trie key's first nibble in word 0 (xe_st.tl XS_W_NIB_SHIFT, read from the sealed key table by its emitter), so a worker keeps only its own entries by word 0 alone and reads the key table's hashed keys for those: nobody hashes a key twice and L posts one record per worker per taken slice instead of 5.75 128-byte records per transaction. Account groups and removals go out as r3_acct/r3_delacct ahead of the range. A range is reused only after xr3_done(end) (every worker past it) and the block's commit.
- **Provider** (src-tl/xe/xe_r3p_mem.tl): r3 reveals untouched subtries from the cold tier's own mpt_mem tries as its forked workers inherit them at r3_start, so xe keeps no second trie.
- **Pipeline**: L closes block N in r3 and hands the sealer one record; block N+1 executes at once; the sealer builds the transactions root, receipts root and bloom from the XR refs and kernel results (src-tl/xe/xe_seal.tl: ordered tries built bottom-up with 8-way keccak, hot receipts for transfer and transferWithMemo straight-line), then waits r3_root(N) and seals. Nothing on L.
- **The in-memory node today** (store/state_r3.tl): the STATE_FILES=full validator builds with FULL_R3=1 and runs its state root through r3 only with TL_FULL_R3=1 (2 workers; the default is 0, inline mpt_mem roots, since 9dfdcc94: r3 at 2 workers peaked above the 24G cap). A bench states its root mode: scripts/engine/xe_box.sh run refuses a leader that roots inline unless ROOT_INLINE=1, and scripts/node-build/bench.sh sets the builder's TL_FULL_R3 from FULL_R3. On the bench box (load.sh bloat1gf 150k offered, MEM_CAP=24G, N=3) 2 workers gave 37,490 tx/s median against 31,799 (+17.9%) and a serial root of 1.5-3.0 us/tx against 6.9-10.5; 4 workers reached 40,009 once but were OOM-killed in 3 of 4 runs (docs/REAL_STATE.md, "In-memory node: state roots through r3").

Measured on the bench box (m4-metal-large FRA2, EPYC 9254, governor performance, clock capped at 2.9 GHz by the platform; earlier boxes boosted to 4.15 GHz, so compare within a table), N=3 interleaved medians (range):

| what | base | change | commits |
|---|---|---|---|
| r3 worker CPU, r3_slot path, no bloat (r3_bench R=8, 40k tx per 400 ms block, flush 16,384) | 5.98 (5.98-6.03) us/tx | 6.09 (6.07-6.22) | main vs 83d3c6ab (landed as cab70c33..24ac032e) |
| same, 10 GiB shape | 7.10 (7.07-7.11) | 7.04 (7.03-7.12) | same |
| r3 worker CPU fed by WSR (no bloat / 10 GiB) | | 6.62 (6.61-6.63) / 7.52 (7.52-7.61); apply +0.6 / +0.5 us/tx (key-table rows) | same |
| close-to-root (no bloat / 10 GiB), r3_slot / WSR | 16.3 / 19.3 ms | 16.1 / 19.4 and 16.5 / 19.5 ms | same |
| r3 worker CPU with wip/roots-cpu (512-message hash chunks, span reads, word-wise values, generated branch encoder), no bloat / 10 GiB | 6.01 / 7.04 us/tx | 5.56 / 6.53 (-7.5% / -7.4%) | main vs wip/roots-cpu (landed as 12adf299..fb767eb3) |
| r3 worker CPU on a 4,060 MHz box after the leaf, batch and memory changes and the compiler's codegen work, no bloat / 10 GiB; then compiler guard folding (cdb82b8e vs 2bb4cb10, r3 sources identical) | 3.43 / 3.98 us/tx | 3.39 / 3.95 (-1.2% / -0.8%); close-to-root 10.1-10.9 / 11.8-12.3 ms | cdb82b8e vs 2bb4cb10, N=3 interleaved, roots identical |
| close-to-root with wip/roots-cpu, no bloat / 10 GiB | 16.2 / 19.3 ms | 14.1 / 16.7 ms | same |
| in-memory node's state root on its validator thread (scripts/node-build/bench.sh TXG=1, 40,000 accounts, ~32k tx blocks, TASKSET=0-7, blocks 3-10) | 5.15 us/tx (TL_FULL_R3=0) | 2.17 (r3, 4 workers), 1.96 (8 workers) | roots/fullr3 cc4c35a9 |

What the root costs at 100k tx/s: ~6-7 us/tx of worker CPU at 2.9 GHz (about 0.6-0.7 of a core at 100k tx/s, none serial). The work per transaction is already near its minimum (5.75 ring entries, 7-8 hashes, ~7.5 node visits: a leaf, its bottom branch and a share of the levels above); what is left is instructions per node in tl0c's output (~27k non-keccak instructions per transaction on a 4-vCPU dev VM by callgrind: branch encode 3.6k before the generated encoder, walks 4.1k, collect 2.4k), routed to the compiler lanes (addressing modes, constant-length copies, inlining, register-held span bases). Close-to-root is 14-17 ms at 40k-transaction blocks; at 100k tx/s with 300-400 ms blocks the close's work is the last flush interval's dirty paths plus the dense top levels of the nonce trie, so the knobs are the flush interval (8,192: ~7-9 ms for ~4% more CPU, docs/engine/r3.md) and hashing at write time (a prototype took 20% off the close on a dev VM for 6% more CPU).

The sealer's roots (xe_seal) have no box number yet: on a 4-vCPU dev VM they ran 1.1-1.4 us/tx at the public mix's 55% transferWithMemo (2.6-3.7 for the node's path on the same inputs), about twice their keccak floor; the next cut is the two tries on two cores.

## Intake, admission and the node (ADMIT)

Scoreboard (docs/REAL_STATE.md, "xe milestone: xe in memory, a lone validator, under load.sh at the scoreboard's 24G"): xe
45,322 tx/s median (N=3, 8ca14e00) against the in-memory node's 34,771 (36c6148c; at 8ca14e00 the full node is OOM-killed
at 24G), load.sh tip20 at 150k offered, bloat1gf, CPUS=0-7, MEM_CAP=24G.

| Stage, per tx (bench box) | Today's node | xe | Where |
|---|---|---|---|
| front end: HTTP, JSON, hex, RLP, answer | ~4.4 us | 1.16 us | xe_fe.tl (decode once into XR) |
| the four keccaks (tx hash, signing hash, replay, seen) | ~1.69 us | 0.44 us (8-way) | xe_fe.tl |
| sender recovery (8-lane IFMA, batch 256) | 7.3 us | 7.3 us | crypto |
| admission | 1.79 us (+ the mempool process's decode, pool, mirror) | 0.20 us (batch), fin 0.04 | xe_adm.tl |
| selection on the leader | 1.6-1.9 us | ~0.01 us | xe_pipe.tl (a ring pop) |
| processes holding the state | 2 (validator + mempool mirror) | 1 | xe_in.tl (no mempool process) |

Open: admission in a process of its own reading only xe's arenas (today it runs between the leader's steps, so a
single sender pipe's answers wait up to a build: W8 measured ~34.2k vs ~41.2k offered on one pipe at 50k);
front-worker syscalls (~10 us/tx of kernel for the loopback answer).


## TigerBeetle's ideas against the 1M design (CONS)

Status: measured model, 2026-11-30; no code change (nothing here beat the bar for an env flag at today's caps). We read [TigerBeetle](https://github.com/tigerbeetle/tigerbeetle) at 0aeb306 (docs/ARCHITECTURE.md, docs/internals/vsr.md, src/config.zig, src/vsr/checksum.zig) and tested three of its ideas: VSR's pipelined prepares (up to pipeline_prepare_queue_max = 8 in flight) with batched acks and group commit, and its AEGIS-128L checksum on every message and block. Box: m4-metal-large (EPYC 9254), performance governor, main 8ec68d95. Load rows: xe_box.sh run at 150k offered, N=3 (x150a/b/c), and one row at 250k (x250a); bundle FULL_R3=1 STATE_FILES=xe, env TL_XE_SRC=1 TL_XE=3 TL_FULL_R3=1 TL_PAR=0 TL_WARM_BUILD=0 TL_BS_W=1 TL_RPCW=6, MEM_CAP=24G. Microbenchmarks: one core (CPU 28), run while the box was idle between load rows, N=3 rounds, every round within 1% of the others. **All rows are UNVERIFIED**: the full-validator import in xe_box.sh verify failed at 8ec68d95 (import_ok=0 on every row), so import speed was not measured.

**What bounds a block today (P and F lines, scripts gap.py and pf.py, medians of x150a/b/c).** Landed 79,974-81,253 tx/s (xe_box.sh show), 82,798-84,145 tx/s between proposals. The 400 ms cadence (VG_BLOCK_MS less the last build's lead) sets the interval: 323.5-329 ms p50. **PR_MAXTX = 32,768 never binds**: no block has more than 31,890 transactions. 31,890 is the 8 MiB block-bytes cap (PR_CAP less the 64 KiB reserve, ~261 bytes a tip20 transaction). Blocks alternate between 31,890, leaving 3.2-3.5k ready, and ~23.4k, which drains the queue. So at 150k offered, the cap is cadence x byte cap together with intake (~85.5k/s arriving). At 250k offered (x250a, N=1) blocks are 31,890 p50 and the rate is 92,192 tx/s between proposals (89,014 landed). So the hypothesis of 400 ms x 32,768 = 81,920 is refuted in its detail. The ceiling at this cadence is 31,890 / ~0.33 s, about 94-100k, from bytes rather than transaction count. A block's leader timeline (p50, L's thread):

| P(N) -> consensus round | finalize(N) (F fin_us) | idle, the cadence wait | build N+1 (P b=) | of which exec incl. root / root / seal | send |
|---|---|---|---|---|---|
| 14.0 ms | 70.9-71.1 ms (2.55-2.58 us/tx) | 154-155 ms | 83.5-90 ms (3.28-3.42 us/tx) | 63-69 / 23.4-23.7 / 19.8-19.9 ms (2.55-2.66 / 1.03-1.12 / 0.71-0.72 us/tx) | 2.3 ms (0.08 us/tx) |

**(a) Pipelined proposals, VSR-style.** TigerBeetle orders first and executes afterwards: a prepare carries no state root, so a primary keeps 8 prepares in flight and hash-chains them by checksum. A Tempo header carries the state, receipts and transactions roots, and block N+1's header needs N's digest. So the Tempo analogue is to execute N+1 on N's post-state while N's root, seal and finalize run elsewhere: docs/ENGINE.md's W3, node/pipe.tl for disk3. xe has no such path. On L, N+1's build starts only after F(N) (pf.py: finalize end to next build 154-155 ms, never negative in the median).
- **At today's cadence it recovers 0 tx/s.** L idles 154 ms of each ~325 ms interval, so nothing it overlaps is on the critical path. This matches disk3's measured no-win under load (docs/REAL_STATE.md, "Pipelined disk3 with the cadence rule").
- **Once blocks are cut when full rather than on the clock** (the "full" rule node/pipe_glue.tl already has), the serial loop per full block is about 14 + 80 + 97 = 191 ms (x250a), so about **167k tx/s**.
- Taking finalize and the consensus round off L (commit N concurrently, as TigerBeetle replicates concurrently while it executes sequentially) leaves the build alone: 3.31 us/tx, about **300k**.
- Moving the root wait and the seal to a sealer stage as well (N's root and seal while N+1 executes, xe_seal's stated design) takes out 1.05 + 0.69 us/tx, leaving about 1.6 us/tx, about **600k**. The rest, to 1 us/tx for 1M, is the build's records, fill and emit, not pipelining.
- **Adopted as the design for 300k and up**: a pipelined xe propose (execute ahead, finalize and seal off L). It needs the cut-when-full cadence, or it loses the way disk3's zero cadence did (-24%). It must be tested on the Simplex VOPR (6978e86a) before a box A/B.
- **Rejected: consensus pipeline depth above 1.** commonware Simplex, which Rust tempo pins, proposes view v+1 once v is notarized. tempolang already proposes before finalizing, so the leader's depth is 1 notarization. 8-deep like VSR would be a protocol change upstream, not a tempolang flag. It matters only on a real network: at 1M with 8 MiB blocks the chain needs about 31 blocks/s, a 32 ms block time, below a cross-region notarization round trip.

**Batched acks and group commit: rejected, nothing to batch.** The block is already TigerBeetle's batch: a prepare holds ~8k transfers, a block 31,890 transactions. Per view each validator sends one notarize and one finalize. With n = 4 that is 24 vote messages a block, 0.00075 a transaction; the block's parts at BP_BYTES 256 KiB are 32 per peer. Durable writes per block on a lone validator are the two vote-journal fdatasyncs before broadcast (simplex.tl, sx_validator.tl journal_persist). A 256-byte write plus fdatasync on the box's data disk (ext4 on md RAID0 NVMe) measured **52.5-53.1 us p50, 57-59 us p90 and 147-174 us p99**, 3 x 400 operations. Two a block is 0.11 ms, 0.003 us/tx at 31,890 a block, and 3.4 ms a second even at 1M tx/s. With TL_BS_W=1 the block store is already an asynchronous group-committing writer.

**(b) Per-block checksums (TigerBeetle: AEGIS-128L MAC with a zero key, src/vsr/checksum.zig).** One byte-capped block (8,323,072 bytes, 31,890 transactions) and one transaction (261 bytes), CPU time, N=3:

| function | block (ms) | GB/s | per tx in the block (us) | one 261 B tx (ns) | where tempolang uses it |
|---|---|---|---|---|---|
| FNV-1a, a byte at a time (tl, net/bstore.tl bs_fnv) | 8.054-8.057 | 1.03 | 0.253 | 247-254 | block store record checksum (bs_sum) |
| keccak256 one stream (tl, x86_jit permutation) | 11.293-11.299 | 0.74 | 0.354 | 389-390 | tx hash, tx and receipts roots, header digest (protocol) |
| ChaCha20-Poly1305 seal (tl, chacha_jit) | 4.913-4.929 | 1.69 | 0.154 per peer | 400-401 | every p2p record (commonware stream, protocol) |
| AEGIS-128L MAC (C, AES-NI) | 0.318-0.320 | 26.1 | 0.010 | 45.7 | none |
| CRC32C, SSE4.2, 1 / 3 streams (C) | 0.755 / 0.253-0.255 | 11.0 / 32.7 | 0.024 / 0.008 | 25.8 / 20.9 | none |
| 4-lane 64-bit word hash (tl, no AES or CRC instructions) | 0.730 | 11.4 | 0.023 | 29 | none |

- **Rejected for protocol hashes and the wire cipher.** keccak (tx hashes, both roots, the digest) and ChaCha20-Poly1305 (commonware stream records) are fixed by agreement with Rust tempo. What TigerBeetle's design does carry over: hash or seal once, off L, and send the same bytes. A block's broadcast seals 4.9 ms per peer: 0.46 us/tx at n = 4, half of L's 1 us/tx budget at 1M. So per-peer sealing must run on sender workers, never on L. It is 0 on the lone-validator scoreboard, which has no peers.
- **Adopted in principle for the block store's own record checksum** (a tempolang-only format), not implemented here. FNV-1a costs 8.05 ms a block, 0.253 us/tx: on L with TL_BS_W=0 (the default), in the writer with TL_BS_W=1 (these rows). AEGIS-128L is 25x faster, and a word-wise hash tl can run today is 11x faster. Use the header's reserved word at offset 12 as the checksum id, so readers take both formats. At 1M tx/s that saves ~0.24 of a core in the writer and nothing on L while TL_BS_W=1. The larger, already-measured win is TL_BS_W=1 itself: L -0.94 us/tx at 88e77ad, docs/REAL_STATE.md. AEGIS or CRC32C in tl needs aesenc or crc32 in tl0c or x86_jit. (This is row 18 of the shared TigerBeetle table, owner ALLOC.)

**Already adopted (same idea, earlier):** TigerBeetle's prefetch-then-synchronous-commit is xe's shape. Admission gathers values into the kernel's columns, and xe_tx runs with no I/O and no hashing (section 2).

**Not measured, and why:** verified import speed (the verifier was broken at 8ec68d95); the pipelined xe propose (no such code path; the numbers above model it from L's measured stages); multi-validator vote and part traffic (the scoreboard is a lone validator).

## Ideas from TigerBeetle (disk engine, toward 1M tx/s)

Status: v0, 2026-11-29, design and A/B plans; nothing here is measured yet. Credit: [TigerBeetle](https://github.com/tigerbeetle/tigerbeetle), the financial transactions database by the TigerBeetle team, read at commit [0aeb3065](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72) (its code, [docs/ARCHITECTURE.md](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/docs/ARCHITECTURE.md) and docs/internals). Every TigerBeetle reference below is a file and line at that commit; every tempolang reference is main 8ec68d95 unless it names another commit. Numbers marked *(est.)* are estimates; every other number cites the run that measured it.

This is the disk engine's (disk3 and xe over disk3) share of a shared idea table. xe's ARCH lane adds its rows to the same table, in the same columns, rather than a second section.

**What 1M tx/s means here.** On the 8 cores of the scoreboard (CPUS=0-7), 1M tx/s is 8 us of CPU per transaction in all and at most 1 us on any serial stage. A 400 ms block then holds 400,000 transactions. Two protocol facts bound it before any code does: the 3M-entry expiring-nonce ring with txgen's 10 s validity window caps sustained throughput at 300k tx/s (ENGINE.md section 2), so 1M needs a shorter window or a larger ring; and the per-block interval today is a fixed part plus a per-transaction part (docs/engine/netbench_gap.md), whose per-transaction part must fall under ~1 us.

**The shared A/B method** (every row below, unless the row says otherwise): a bench box (m4-metal-large, performance governor, clock gate passed), the xe-over-disk3 bundle (`STATE_FILES=xe XE_COLD=disk3 sh scripts/harness/pack.sh`) or disk3's where the row says, both arms built from the same main with the change behind a switch, arms rotated A B | B A | A B (N=3 interleaved), `scripts/storage/run.sh <dataset> load` with CPUS=0-7 MEM_CAP=24G COLD=1, both phases at DURATION=90; 50k offered with LOAD_ACCOUNTS=2000 and one sender pipe; 150k with TXGEN_PIPES=4 TXGEN_CPUS=8-23 LOAD_ACCOUNTS=1250 `--max-pending 0`; bloat10gf, and bloat75gf where the row says "75". Report medians with [min-max], node CPU per transaction from scripts/bench-box/budget.py, L's per-area us/tx from a perf profile of every node process (as in docs/REAL_STATE.md "Where xe over disk3 beats disk3"), and the commit. "cold-heavy" is `WORKLOAD=cold` at bloat10gf, 50k (docs/engine/coldload.md).

### Summary

| # | Idea | Verdict | Owner | The A/B that decides it |
|---|---|---|---|---|
| 1 | Batch everything | adopt (block level, in place); test (the wire) | SHARD (JSON-RPC batches), TPC (io_uring) | JSON-RPC batches of 64 vs 1, and io_uring multishot vs epoll in the front workers: front-worker us/tx (user, sys), syscalls/tx, tx/s; 50k and 150k at 10 |
| 2 | Prefetch, then execute | **test first, adopt if it passes** | W8 | P stage on (TL_XE_PF=1) vs off: L's store-read us/tx, misses on L per block, tx/s, block p99; 50k and 150k at 10 and 75, and cold-heavy |
| 3 | Static allocation | adopt (xe, done); test (disk3, r3) | ALLOC | disk3's and r3's regions planned at startup vs today: faults per block per process, cgroup peak, block p99, tx/s; 150k at 75 and cold-heavy |
| 4 | Fixed-size records, parsed in place | adopt inside the node (mostly done); reject on the wire | IFACE | finalize reading the block's XR records in place vs its second decode: L's finalize and decode us/tx, tx/s; 50k and 150k at 10 |
| 5 | One deterministic core and io_uring | adopt (serial L for the hot shape); test (io_uring writes); reject (threads) | SCHED | xe_par_block P=8 vs serial on tip20 and public-mix; merge-child page writes through io_uring O_DIRECT vs pwrite + fdatasync at 75 |
| 6 | Paced, manifest-level compaction | **test first, adopt if it passes** (pacing); reject (an LSM layout) | W1 | A0 instrument, A1 restart without the in-line merge, A2 paced merge vs whole merge: restart-block root, RPC stalls, adoption ms, block p99, bytes written per tx, tx/s; 50k and 150k at 10 and 75, and cold-heavy |
| 7 | Group commit, pipelined replication, checksums | adopt (in place); test (pipelining depth, O_DSYNC WAL) | W3 | PIPE_PROPOSE=1 vs 0 on 4 AWS validators and on the box at 150k; WAL O_DIRECT\|O_DSYNC vs write + fdatasync: finalize latency, tx/s |
| 8 | VOPR at scale | adopt | W7 | the VOPR with disk3 nodes (stager, merges, r3 restarts, storage faults) vs today's: canaries caught, seeds to catch each, seeds per core-hour |
| 9-21 | xe in memory's rows: the leader only orders, prefetch a block ahead, apply later, blocks in flight, paced root close, many transactions per request, one io_uring enter, order on arrival, static allocation, a hardware checksum, fixed result cells, homogeneous batches, a VOPR over the pipeline | test (20: adopted) | SCHED, IFACE, ROOTS, SHARD, TPC, ALLOC | each row's own, in "xe in memory: its rows" below, with its result |

### 6. Paced, manifest-level compaction that never stalls commit (W1)

**What TigerBeetle does.**

- The unit of time is the op: one prepare of up to 8,190 transfers. A bar is `lsm_compaction_ops` = 32 ops ([config.zig:164](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/config.zig#L164)), split into two half-bars of 16 beats ([lsm/compaction.zig:76](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/lsm/compaction.zig#L76)).
- After every commit the replica runs one beat of compaction as a commit stage: `CommitStage` .compact ([vsr/replica.zig:83-113](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/replica.zig#L83-L113)), `commit_compact` ([vsr/replica.zig:4967](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/replica.zig#L4967)), `Forest.compact(op)` ([lsm/forest.zig:384-438](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/lsm/forest.zig#L384-L438)). The next op executes only after that beat. Compaction is not asynchronous; it is bounded per op.
- Pacing is `compact_trees_start` ([lsm/forest.zig:440-515](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/lsm/forest.zig#L440-L515)). At the first beat of each half-bar every active (tree, level) compaction reports its whole input (`half_bar_commence`, [lsm/compaction.zig:565](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/lsm/compaction.zig#L565)). The forest sums the inputs. Each beat's quota is `div_ceil(input left, beats left)` ([lsm/forest.zig:505-512](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/lsm/forest.zig#L505-L512)). `beat_commence` caps each compaction at that quota ([lsm/compaction.zig:903-920](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/lsm/compaction.zig#L903-L920)), and `compaction_dispatch` stops when `beat_exhausted` ([lsm/compaction.zig:382-386](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/lsm/compaction.zig#L382-L386)). Quotas count input values, not IO, so they are deterministic across replicas ([lsm/compaction.zig:366-378](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/lsm/compaction.zig#L366-L378)).
- Levels alternate by half-bar (`level_active`, [lsm/forest.zig:1093](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/lsm/forest.zig#L1093)), so a level is never input and output of two compactions at once.
- Each beat's grid blocks are reserved up front (`compact_trees_reserve_grid_blocks`, [lsm/forest.zig:520-575](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/lsm/forest.zig#L520-L575); `Grid.reserve`, [vsr/grid.zig:678](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/grid.zig#L678)), so a beat never waits on allocation.
- The mutable table's sort is also spread over the beats (`Tree.compact`, [lsm/tree.zig:554](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/lsm/tree.zig#L554)).
- The manifest log compacts on each half-bar's last beat with its own pace ([lsm/manifest_log.zig:660](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/lsm/manifest_log.zig#L660), `Pace` [lsm/manifest_log.zig:1076](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/lsm/manifest_log.zig#L1076)).
- Tables carry snapshot ranges in the manifest, so a reader sees a consistent level set while compaction moves tables.
- Why: "compaction work is evenly spread throughout the operation, bounding the worst-case latencies" ([docs/ARCHITECTURE.md "Determinism"](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/docs/ARCHITECTURE.md#L281-L306); [docs/internals/lsm.md "Compaction"](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/docs/internals/lsm.md#L37-L139)).

**What disk3 does today.**

- The store is datadir v2's radix-bucketed hashed pages, with delta layers in shared memory and a WAL (one record per block). The stager (TL_D3_STX=1, src-tl/node/state_disk3_stx.tl; docs/engine/disk3.md section 11) owns it: it takes blocks from a 1 GiB ring of 1,024 entries (stx.tl:58-62), stages, finalizes and syncs the WAL.
- **A merge is all at once.** `v2m_after` (src-tl/store/v2_merge.tl:669) calls `v2m_start` (:598) when the finalized layers reach K, layer bytes pass half the budget, or the live WAL passes a quarter. K is `v2w_kk`, default 32 blocks (v2_wal.tl:112), about 13 s at the 400 ms cadence; the budget is `v2w_bud`, 2 GiB (:119). `v2m_fork` (v2_merge.tl:508) forks a child that rewrites every finalized layer as one batch: copy-on-write pages, index chunks and the meta chain, a sync, then the superblock flip (`v2m_write` :120; the Merge session :1-21).
- **Adoption is all at once.** `v2m_poll` (:628) and `v2m_adopt` (:995) re-read the superblock, the meta chain and the whole index on the stager, mark every page and rebuild the free list. That costs 0.4-0.5 s of CPU and ~55k minor faults at 10 GiB, and 0.6-1.3 s and 110-160k faults at 75 GiB (docs/engine/disk3_profile.md "10 vs 75 GiB", bench box, no commit or N recorded). The stager finalizes nothing meanwhile, and the split mempool process waits in `d3x_pin_wait` (stx.tl:1493). At 75 GiB the RPC stalls 0.9-1.8 s at each adoption (every ~10 s), and 4.7-6.6 s of intake is lost per 60 s phase, against 1.9-3.4 s at 10 GiB (disk3.md section 11). The forked merges themselves run 2-10 s at 75 GiB warm, 23% of it in `v2d_read`. Letting the reader lag instead of waiting (TL_D3R_LAG=1) took bloat75gf cold from 25,061 to 29,317 tx/s (N=2). That is the size of the prize.
- **An r3 restart waits for a whole merge.** Since 32bd412c r3 restarts when a worker passes TL_D3_R3_MIB (1,536 MiB; docs/engine/r3_bound.md). `d3x_r3_settle` (stx.tl:1184) first waits for a merge in flight, then merges every layer in-line, and only then does `d3x_r3_fork` (:1207) fork the new workers. Recent box runs timed that in-line merge at 5.3-8.4 s; it is not a REAL_STATE row yet, and A0 records it.
- The cold-heavy run at 32bd412c (docs/REAL_STATE.md, N=3) shows the cost:
  - 6-7 restart blocks per run, with roots of 5.8-20.8 s against a 73-85 ms median;
  - 92-95 s of root time over a ~300 s run (31%);
  - a warm block p99 of 13.9 s.
- Write volume is estimated only (docs/engine/store_structures.md): ~33 MB/s for the tip20 load and ~300-400 MB/s at 10-100 GiB recipients *(calc)*. At 1M tx/s that is 10-25x more per merge *(est.)*, so an all-at-once merge or adoption grows with throughput and with the store.

**Proposed change: merge and adopt in beats.**

1. **Bar and beats.** A bar is K finalized blocks (today's 32), and each finalized block is a beat. The bucket space (the hashed key's top bits) splits into S slices (S = K to start).
2. **Quota per beat.** At a bar's first block the stager counts each slice's entries in the layers left by the bar before (it already has each entry's buckets, `v2g_buckets`). The input is their sum, and each beat's quota is `div_ceil(input left, beats left)`, TigerBeetle's rule.
3. **One beat.** After each finalization the merge rewrites whole slices until the quota is met: their dirty buckets copy-on-write, their index chunks, a sync, then a flip that records "slice s merged through block b" in the meta chain (a per-slice manifest entry). The bar's pages are reserved from the free list at its start, so a beat never searches for free pages.
4. **Reads.** A lookup reads the layers newer than its slice's mark, then the pages, as TigerBeetle's snapshot ranges do. A layer is dropped once every slice has merged past it, so live layers stay under two bars: a fixed memory limit.
5. **Adoption by slice.** Readers reload only the flipped slices' index chunks, ~1/S of today's reload per block *(est. 20-40 ms at 75 GiB, against 0.6-1.3 s at once)*, so no reader pins wait seconds.
6. **r3 restarts without a merge.** New workers fork over the pages at the slices' marks and stream the layers above them. That is what `v3p_catchup` already does without the stager (disk3.md section 4), and here it is at most two bars of layers. `d3x_r3_settle` then waits for at most the current beat.

The first, smaller step (A1) needs no new merge: under the stager, `d3x_r3_settle` streams the layers to the new workers instead of merging them in-line, as the path without the stager does.

LSM itself stays rejected for disk3's layout (ENGINE.md section 3: 20-30x write amplification, and the trie would need a second keyspace). What disk3 takes is the pacing, the per-slice manifest and the up-front reservation, not the levels.

**Expected effect** *(est.)*:

- At 75 GiB: the 0.9-1.8 s RPC stalls go, and so do the 4.7-6.6 s of intake lost per 60 s (8-11% of intake time). Est. +5-10% at 150k, as TL_D3R_LAG's +17% bounds it from above.
- Cold-heavy: restart-block roots under 1 s instead of 5.8-20.8 s, and the warm p99 from 13.9 s to under 1 s.
- Toward 1M: the stager's serial work per block becomes a bounded fraction of a bar's input, the only form that stays bounded as the write rate grows 10-25x.

**A/B (box, N=3 interleaved; the shared method).**

- **A0, instrument at main (no behaviour change).**
  - What it adds to the stager's line: adoption ms per block, the stager's finalize gap, `d3x_pin_wait` ms, each merge child's duration and bytes written (/proc/<pid>/io write_bytes), and `d3x_r3_settle` ms.
  - Where it runs: disk3 and xe over disk3, at 150k on 10 and 75, and cold-heavy.
  - It settles the 5.3-8.4 s figure and gives write bytes per transaction.
- **A1, the restart's settle streams the layers instead of merging (TL_D3X_SETTLE=stream vs merge).**
  - Where: cold-heavy, and 150k at 75 with TL_D3_R3_MIB lowered to 512 to force restarts.
  - Metrics: restart-block root p50 and max, the sum of restart root time, cold and warm tx/s, block p99.
  - Pass: every restart block's root under 1 s, tx/s not lower.
  - Result (Nov 30, docs/REAL_STATE.md "Stager timings and the streamed settle"): fails. Streaming cuts the settle to
    0.05-0.39 s but not the restart's root (cold-heavy 8,406 against 9,605 tx/s; at 75 GiB with 512 MiB the streamed
    layers push the fresh workers past the budget and r3 restarts every block). Merge stays the default; the restart
    itself is the cost.
- **A2, paced merge (TL_V2M_PACE=1 vs 0, S=32).** Spec: docs/engine/v2_pace.md, with a first step that needs no
  format change (the merge child hands its index and free-list delta over; TL_V2M_HANDOFF).
  - Where: 50k and 150k at 10 and 75, and cold-heavy.
  - Metrics: tx/s, block p50 and p99, RPC polls over 200 ms summed per phase, adoption ms p99, bytes written per transaction, the merge's CPU.
  - Pass: at 75, block p99 within 1.5x of p50 and no polls over 500 ms; at 10, tx/s within 1% of base or better.
  - Correctness before the box: tests/store/v2_dst.sh with power loss at every disk op of a beat, and canaries for a slice flipped before its pages sync and a lookup that skips a slice's newer layers. tests/node/state_disk3's stager restarts must stay alike to full mode.

### 2. Prefetch every object a block touches, then execute (W8)

**What TigerBeetle does.**

- A commit runs as stages: prefetch, stall, reply_setup, execute, compact (`CommitStage`, [vsr/replica.zig:83-113](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/replica.zig#L83-L113); `commit_dispatch` [vsr/replica.zig:4398](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/replica.zig#L4398)). `commit_prefetch` ([vsr/replica.zig:4739](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/replica.zig#L4739)) calls `StateMachine.prefetch` ([state_machine.zig:1220](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/state_machine.zig#L1220); the call at [vsr/replica.zig:4778](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/replica.zig#L4778)), and only then does execute call `StateMachine.commit` ([vsr/replica.zig:5460](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/replica.zig#L5460)).
- For create_transfers the footprint resolves in two rounds (`prefetch_create_transfers`, [state_machine.zig:1381-1475](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/state_machine.zig#L1381-L1475)).
  - Round 1: every transfer id, plus the pending id of a post or void.
  - Round 2: the debit and credit accounts. For a post or void they come from the pending transfer round 1 read ([state_machine.zig:1436-1448](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/state_machine.zig#L1436-L1448)), so this is a footprint of depth 1.
- `Groove.prefetch_enqueue` ([lsm/groove.zig:961](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/lsm/groove.zig#L961)) dedups keys in a map of fixed capacity (`getOrPutAssumeCapacity`). It answers keys already in the object cache or the mutable table at once ([lsm/groove.zig:985-1080](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/lsm/groove.zig#L985-L1080)). Only misses become storage reads, up to `read_iops_max` in parallel (`Groove.prefetch`, [lsm/groove.zig:1304](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/lsm/groove.zig#L1304)).
- Execution reads only the cache: `Groove.get` ([lsm/groove.zig:840](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/lsm/groove.zig#L840)), `get_account` ([state_machine.zig:4469](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/state_machine.zig#L4469)). An update hard-unwraps the cached object ([lsm/groove.zig:1776](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/lsm/groove.zig#L1776)), and verify builds assert that every key looked up was enqueued ([state_machine.zig:3607-3609](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/state_machine.zig#L3607-L3609)).
- The prefetch capacity is derived from the batch limit ([state_machine.zig:4574-4636](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/state_machine.zig#L4574-L4636)).
- Why: commit "doesn't do any reading from storage" ([docs/ARCHITECTURE.md "Synchronous Execution"](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/docs/ARCHITECTURE.md#L424-L434)).

**What tempolang does today.**

- **Two prefetches lost on the box, and both lost for reasons TigerBeetle's design avoids.**
  - disk3's admission prefetch (`d3pf_admit` in the split mempool process; `v3p_run`, src-tl/store/v3_pf.tl:584: one `keccak256_many` and one io_uring batch of up to 16,384 keys) capped the mempool process. It has been off since 5a44c733. Off won every cell at 0420b199 (N=3), e.g. bloat75gf 150k warm 19,587 -> 24,801 tx/s (disk3.md section 5).
  - The block-begin batch (`d3pf_block`, node/state_disk3_pftx.tl:23, TL_V3_PF=4) ran on the serial thread and cost 9% at 10 GiB 150k (28.3-28.5k vs 30.6-31.3k, 8100c46a). 99.6% of the block's keys were already resident, so it hashed and probed for nothing.
  - TigerBeetle's prefetch is a stage of its own, and it drops resident keys before any hashing or IO.
- **xe over disk3: L reads the store itself.** In the profile at 335d47ea (10 GiB, 150k, N=3), L's state reads from the store are 4.83 us/tx against disk3's 1.19. L is 18.0 us/tx in all (REAL_STATE "Where xe over disk3 beats disk3").
  - `d3_fill_ahead` (src-tl/node/state_disk3_xe.tl:345) takes the forked reader's answers first (`d3_fv_take`), then admission's batch or the miss path, one key at a time. Per key, `d3e_fill1` is @insns(1795) and `xc_fill` (:418) @insns(1461).
  - The forked reader (`d3_fv_post` / `d3_fv_take`, state_disk3_xe.tl ~1320-1345, 16,384 requests in flight) is already the shape of a prefetch stage, but L posts to it as it fills, not a block ahead.
- **Footprints exist and nothing reads them yet.** Admission keeps a general-tier record's footprint: gen0's depth-0 storage keys of its op, 128 B entries in region XM_R_FP (`xe_adm_fps`, src-tl/xe/xe_adm.tl:1250). L interns them before the general segment (`xfp_intern`, src-tl/xe/xe_fp.tl:172; `xpp_fp`, src-tl/xe/xe_pipe.tl:667). xe_fp.tl says "Execution is unchanged: nothing reads them yet". 203 of 243 ops have a footprint fixed by calldata (docs/engine/xe_state_iface.md).
- **The hot shape's keys are known from the record.** They are the sender's and recipient's balances, the fee payer, the receive policy and the nonce slots (ENGINE.md section 2). Ring slot j of a block is ring_ptr + j, and since 8f4f3866 disk3's nonce-ring tables answer the ring and seen slots.
- **Cold-heavy** is where reads are real: disk3 4,530 tx/s cold at 32bd412c and 6,048 at 630a535a, against Rust's 5,417 and 5,619, with 6.1 KB/tx read cold.

**Proposed change: a P stage one block ahead of L.**

1. **Input.** For block N+1, while L executes N, a forked process P takes the admitted records' keys in selection order:
   - the hot shape's keys, taken from the XR record's fields;
   - the general tier's footprints, from XM_R_FP;
   - not the ring and seen slots, which disk3's nonce-ring tables answer.
2. **Dedup and drop resident keys first.** A fixed-capacity key set per block, sized from PR_MAXTX x the largest footprint, dedups the keys. A key already resident in the record table, or xe-owned, is dropped after one batched probe. Only misses are hashed (one `keccak256_many`) and read (one io_uring batch, `v3p_run`).
3. **Answers.** Each answer, with its epoch, goes into the fv answer ring, which `d3_fill_ahead` already takes first under the epoch rule (`v3t_rd_lag_need`). L never reads the device.
4. **Footprints of depth 1.** Ops whose keys depend on a value read (gen0's `$_FPD_OP` > 0, like TigerBeetle's pending transfers) get a second round in P. Ops with no fixed depth (255) keep the miss path.
5. **Misses are counted, and strict mode checks them.** A fill that takes the miss path for a key of the block's footprint counts as a P miss in the block line. TL_XE_PF_STRICT=1 halts on one, as TigerBeetle's verify assertion does, for tests and DST. ENGINE.md section 5's property, that a prefetch miss changes timing and never results, is tested with strict mode off and P dropping a seeded fraction of its keys.

**Expected effect** *(est.)*:

- L's store reads go from 4.83 to ≤1 us/tx at 10 GiB 150k, and L from ~18 to ~14 us/tx.
- The largest gain is at 75 GiB warm 150k, where xe over disk3 fell to 21,539 tx/s with 3.8 KB/tx of warm device reads (X1 at f049e15b, unverified rows).
- Cold-heavy: each dependent miss's ~60 us of device latency (ENGINE.md section 8) leaves L.
- Toward 1M: L's 1 us/tx budget leaves no room for any device read or store probe on L, so P is required, not optional. A 400k-transaction block is ~2M keys before dedup. At 19-26 ns per batched probe (EXEC_ENGINE.md "Allocation and layout"), the residence check is ~40-50 ms of P's 400 ms per block, plus 3-5 us of CPU per real miss through io_uring.

**A/B (box, N=3 interleaved; the shared method).**

- **B0, at main.** Add misses on L per block and L's store-read us/tx (perf areas) to the block line. Run 150k at 10 and 75, and cold-heavy.
- **B1, P on (TL_XE_PF=1) vs off, with xe over disk3 and TL_XE_SRC as the scoreboard sets it.**
  - Where: 50k and 150k at 10 and 75, and cold-heavy.
  - Metrics: tx/s, L's us/tx and its store-read share, misses on L per block, device read bytes per transaction, block p50 and p99, node CPU per transaction.
  - Pass: L's store reads under 1.5 us/tx at 10 GiB 150k with tx/s not lower; 75 GiB 150k warm at 30k or more; cold-heavy not lower than base.
  - Correctness before the box: pipe_devnet xe_d3 with TL_XE_PF_STRICT=1 and TL_D3H_CHECK=1, every root checked against the full node.
- Ownership: W8 owns the stage and L's side; W4 (disk3 intake) and ADMIT supply the key lists.

### 1. Batching everything (SHARD, TPC)

- **TigerBeetle.**
  - A request body is `message_size_max` (1 MiB, [config.zig:159](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/config.zig#L159)) less the 256 B header: up to 8,190 transfers of 128 B ([constants.zig:646-648](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/constants.zig#L646-L648); `batch_max`, [state_machine.zig:349](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/state_machine.zig#L349)). Multi-batch packs several batches into one message ([vsr/multi_batch.zig:1-37](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/multi_batch.zig#L1-L37)).
  - Each prepare costs one consensus round, one WAL write and one prefetch; the LSM's mutable table fills once per 32 prepares.
  - Homogeneous batches lift the event-kind branch out of the inner loop ([docs/ARCHITECTURE.md "Batching", "Mechanical Sympathy"](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/docs/ARCHITECTURE.md#L329-L376)).
- **tempolang today.**
  - The block is the batch: up to PR_MAXTX = 32,768 transactions (src-tl/node/propose.tl:113) at the 400 ms cadence, ~17-20k per block at 45-59k tx/s. Each block costs one WAL record with its fdatasync, one r3 close and one seal.
  - Sender recovery batches 256 (29.2 -> 7.3 us/tx, docs/engine/xe_intake.md, 8e72567f). xe's admission takes batches (`xe_adm_batch`, xe_adm.tl:939). L runs a block as [hot][general] segments.
  - **The wire is not batched:** one transaction per HTTP request. The front workers cost 40 us/tx, 13 of it system time, in the in-memory node at 150k (xe_intake.md 1a, 8e72567f), with ~10 us/tx of kernel for the loopback answer.
  - At 1M tx/s, one request per transaction at ~10 us of kernel is 10 cores: more than the box has.
- **Change.**
  - Accept JSON-RPC batch arrays (many `eth_sendRawTransaction` calls in one request), decode each into XR in one pass, and answer with one write.
  - For clients that send one transaction per request, use io_uring multishot receive and batched sends (store/uring.tl has socket send and receive) so syscalls amortize across connections.
  - Keep admission and L in batches of 256 or more and segments homogeneous.
- **Expected** *(est.)*: front-worker system time from 13 to 1-2 us/tx at 64 transactions a request; with multishot alone, about half that cut.
- **A/B.**
  - txgen at 64 transactions a JSON-RPC batch vs 1 (a load.sh switch; txgen sends single requests today, so this needs one), and multishot vs epoll, on the in-memory xe node and xe over disk3.
  - Where: 50k and 150k at 10 (intake does not touch state size).
  - Metrics: front-worker user and system us/tx, syscalls per transaction (perf trace -s), tx/s.
- **Verdict.** Adopt at block level (in place); test at the wire. Real senders send one transaction at a time, so batches help relays and load generators, and multishot is the general fix.

### 3. Static allocation, explicit limits (ALLOC)

- **TigerBeetle.**
  - `StaticAllocator` moves from init to static at the end of the replica's open ([static_allocator.zig:12-78](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/static_allocator.zig#L12-L78); [vsr/replica.zig:739](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/replica.zig#L739)). In static, every alloc, resize and free asserts.
  - Every limit is a config constant: 8 prepares in flight, 1,024 journal slots, 1 MiB messages, 512 KiB blocks, a 1 GiB grid cache and a 128 MiB account cache ([config.zig:130-164](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/config.zig#L130-L164), [config.zig:222-228](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/config.zig#L222-L228)) ([docs/ARCHITECTURE.md "Static Memory Allocation"](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/docs/ARCHITECTURE.md#L189-L231)).
- **tempolang today.**
  - xe has it: one startup plan (`xm_plan`, `xm_open`, src-tl/xe/xe_mem.tl:93, :169), prefaulted. tests/xe_mem enforces 0 faults per steady-state block.
  - disk3 does not. v2's buffers are NORESERVE spans, and the stager's 1 GiB ring is NORESERVE with pages given back by MADV_REMOVE (`d3x_reclaim`, stx.tl:308).
  - r3's worker pools grow with the keys an epoch touches: 1.2 -> 4.5 GB per worker in 100 s cold. That was OOM at ac94599e and is bounded only by restarts since 32bd412c.
  - Adoption takes 110-160k faults at 75 GiB.
- **Change.**
  - Put disk3's record table, the layers' budget, the stager ring, the fv rings and each r3 worker's pool in a startup plan with fixed caps.
  - Run the fault meter (`xm_fault_begin` / `xm_fault_end`) per block in L, the stager, the r3 workers and the fv reader.
  - In tests, a region that would grow past its cap halts.
  - A fixed r3 pool replaces restarts only together with idea 6. Eviction under pinned reader epochs is unsound today (r3_bound.md), but a pool that restarts at a bar boundary over the slices' marks is not.
- **Expected:** the memory peak known at start, against the 24G cap; 0 faults per block on L *(est.)*. Adoption's faults are idea 6's.
- **A/B.**
  - Where: 150k at 75, and cold-heavy.
  - Metrics: faults per block per process, cgroup peak, block p99, tx/s.
- **Verdict.** Adopt for xe (done); test for disk3 and r3.

### 4. Fixed-size, cache-aligned records parsed in place (IFACE)

- **TigerBeetle.**
  - `Account` and `Transfer` are 128 B extern structs with comptime size, alignment and no-padding asserts ([tigerbeetle.zig:26-32](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/tigerbeetle.zig#L26-L32)). The message `Header` is 256 B ([vsr/message_header.zig:71-73](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/message_header.zig#L71-L73)).
  - A batch is cast in place (`stdx.bytes_as_slice`, [state_machine.zig:1384-1388](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/state_machine.zig#L1384-L1388)) from sector-aligned message buffers. A Transfer is two cache lines.
- **tempolang today.**
  - Inside the node, xe already does this. Front workers decode each transaction once into a 256 B XR record, which admission, L and the sealer read in place (src-tl/xe/xe_rec.tl). Account index cells are 32 B and seen cells 8 B; the stager ring's entries are 32 B with a 128 B header (stx.tl:58-69).
  - The external wire is Ethereum's (RLP in JSON hex) and stays.
  - What is left: L decodes 1.37 us/tx (profile at 335d47ea), and finalize decodes the block a second time (L's split: seal 1.19, finalize 1.20 us/tx).
- **Change.**
  - Finalize, the block-store writer and the follower path read the block's XR records in place, keeping RLP only for the network and the block store's bytes.
  - Every record type shared across processes gets a compile-time size check.
- **Expected** *(est.)*: finalize from 1.2 to ~0.4 us/tx on L.
- **A/B.**
  - Arms: TL_FIN_XR=1 vs 0.
  - Where: 50k and 150k at 10.
  - Metrics: L's finalize and decode us/tx, tx/s.
- **Verdict.** Adopt inside the node (mostly done); reject for the wire, which the protocol fixes.

### 5. A single-threaded deterministic core with io_uring, against our sharded leader (SCHED)

- **TigerBeetle.**
  - One thread runs replica, network and storage: `replica.tick(); io.run_for_ns(...)` ([tigerbeetle/main.zig:592-593](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/tigerbeetle/main.zig#L592-L593)).
  - All IO goes through io_uring ([stdx/io/linux.zig:51](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/stdx/io/linux.zig#L51), `run_for_ns` [stdx/io/linux.zig:100](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/stdx/io/linux.zig#L100)), with direct IO and O_DSYNC writes ([docs/ARCHITECTURE.md "Single Thread", "io_uring", "Direct IO"](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/docs/ARCHITECTURE.md#L168-L187)).
  - It works because the per-event work is tiny and everything around it is batched.
- **tempolang today.**
  - tl0 has no threads by design. Stages are pinned forked processes joined by SPSC rings (8.5 ns a record within a CCD, 35 across; table 4).
  - The hot kernel runs ~8M tx/s on one core (table 3), so sharding the hot shape buys nothing. xe_par_block is kept for heavy segments.
  - L's exec window is 4.29 us/tx.
  - io_uring covers reads and sockets (store/uring.tl). The WAL and merges write with plain writes and fdatasync.
- **Change.**
  - Keep one serial L for the hot segment, and shard only heavy segments.
  - Move the merge child's page writes to batched io_uring O_DIRECT writes.
  - The TigerBeetle lesson for 1M: one core does it all only if everything else is batched and off it. L's 1 us/tx budget is the kernel's 0.1 plus handoffs: emit, roots, seal and finalize all leave L.
- **A/B.**
  - xe_par_block P=8 vs serial: the X-M2 bench and 150k at 10, on tip20 and public-mix. Keep serial unless parallel wins on the mix.
  - Merge writes through io_uring vs pwrite: the merge's duration and CPU, block p99, 150k at 75.
- **Verdict.** Adopt the serial L; test io_uring writes; reject threads.

### 7. Group commit, pipelined replication, checksums on every block (W3)

- **TigerBeetle.**
  - Up to `pipeline_prepare_queue_max` = 8 prepares are in flight ([config.zig:155](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/config.zig#L155); `primary_pipeline_prepare`, [vsr/replica.zig:7307](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/replica.zig#L7307)).
  - Each prepare is one journal write plus one redundant header sector (`write_prepare`, [vsr/journal.zig:1789](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/journal.zig#L1789)), with O_DSYNC and no separate fsync.
  - Header and body carry Aegis128L checksums ([vsr/message_header.zig:17-35](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/message_header.zig#L17-L35)). There are 4 superblock copies ([config.zig:160](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/config.zig#L160)), and grid blocks are checked against the parent's checksum ([vsr/grid.zig:91](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/grid.zig#L91)) ([docs/ARCHITECTURE.md "Hash-Chaining", "Protocol Aware Recovery"](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/docs/ARCHITECTURE.md#L540-L607)).
- **tempolang today.**
  - Group commit is the block: one WAL record per block (512 B header and body, checksum at +504, a 1 GiB mirrored ring, src-tl/store/v2_wal.tl:1-50), with fdatasync on a syncer. At 1M tx/s and 400 ms blocks that is 2.5 fsyncs a second.
  - Pages are checked against their parent's checksum (src-tl/store/v2.tl:680), and there are two superblocks.
  - Pipelined propose (PIPE_PROPOSE=1, block N+1 executing while N roots) has not won under load yet (REAL_STATE "Pipelined disk3 with the cadence rule", 3676ce55).
  - ENGINE.md section 8 measured an O_DIRECT|O_DSYNC 4 KiB write at 14.5 us p50, against 17 us for fdatasync on a pre-written file.
- **Change.** Nothing for group commit or checksums, which are in place. Test the pipelining depth (blocks in flight past N+1) where network round trips matter, and the WAL through O_DIRECT|O_DSYNC.
- **A/B.**
  - PIPE_PROPOSE=1 vs 0 on 4 AWS validators (scripts/netbench/aws.sh) at 50k and 150k, and on the box at 150k at 10. Metrics: tx/s, block interval p50 and p99, time to finalize.
  - WAL O_DSYNC vs write + fdatasync. Metrics: the syncer's latency per block, tx/s.
- **Verdict.** Adopt (in place); test the depth and O_DSYNC.

### 8. VOPR, deterministic simulation at scale (W7)

- **TigerBeetle.**
  - Seed and setup: one seed seeds one PRNG ([vopr.zig:127-155](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vopr.zig#L127-L155)), swarm options vary the cluster ([vopr.zig:379](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vopr.zig#L379)), and the whole cluster ticks on one thread ([vopr.zig:847-851](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vopr.zig#L847-L851)).
  - Faults:
    - storage: read and write faults, misdirected writes and crash faults, with an atlas that keeps one intact copy of each block ([testing/storage.zig:51-83](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/testing/storage.zig#L51-L83));
    - network: loss, replay, delay, partitions and clogs ([testing/packet_simulator.zig:21-49](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/testing/packet_simulator.zig#L21-L49)).
  - Checks: a state checker on every commit ([testing/cluster/state_checker.zig:213-219](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/testing/cluster/state_checker.zig#L213-L219)), with storage, grid and manifest checkers comparing replicas byte for byte, then a liveness phase ([vopr.zig:309-355](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vopr.zig#L309-L355)).
  - It runs continuously on about a thousand cores ([docs/ARCHITECTURE.md "Simulation Testing"](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/docs/ARCHITECTURE.md#L309-L328); [docs/internals/vopr.md](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/docs/internals/vopr.md)).
- **tempolang today.**
  - src-tl/drivers/vopr.tl over src-tl/world/sim.tl runs the real Simplex voter as 4 validators in one process: 20 s of virtual time for safety, then 30 s for liveness (vopr.tl:60-61).
    - Faults: loss, replay, delay, clogs, partitions, torn journal writes, read failures, crash and restart, pauses, clock drift.
    - Checks: conflicting or out-of-order finalization, state hash, double notarize.
    - tests/vopr.run: a 300-seed swarm, two replays and mutant swarms M1-M5.
  - The storage DST is separate: tests/store/v2_dst.sh (power loss, bit rot, misdirected writes; SEEDS=4 by default) and v2_kill.sh.
  - tl0c's determinism pass makes nondeterminism a compile error (docs/HILLCLIMB.md "How TigerBeetle does it, and what is adopted", which already adopted TigerBeetle's seams, PRNG, virtual time and fault model).
  - The gap: no VOPR node runs disk3's stager, merges, r3 restarts or xe, and a run is hundreds of seeds, not millions.
- **Change.**
  - A VOPR mode whose nodes run disk3 over store/simdisk.tl, with the stager, merges and r3 restarts as simulated processes under storage faults, and each finalization's store root and pages compared across nodes (TigerBeetle's storage checker).
  - A standing swarm on idle bench-box cores, with a ledger of seeds per commit.
  - New canaries: a merge flipped before its sync, a restart without the catch-up, and idea 6's early slice flip.
- **A/B** (not throughput).
  - A is today's tests/vopr.run; B adds the disk3 mode.
  - Metrics: canaries caught, seeds until each is caught, seeds per core-hour, CI wall time.
  - Node tx/s is unchanged (the mode is build-time).
- **Verdict.** Adopt.

### xe in memory: its rows (ARCH)

The same table's rows for xe in memory (STATE_FILES=xe, section 0's cost model), read from TigerBeetle at the same commit by area: state machine batching and prefetch, static allocation, record layout and wire format, the single-threaded core and io_uring, LSM compaction pacing, VSR pipelining and the VOPR. "Expected" is the effect at 1M in section 0's terms: serial us/tx on L, or parallel lone-core us/tx. Every row's A/B follows section 0's rules (bench box, N >= 3 interleaved, same commit, 88363a52 or later, each chain imported by a full validator). Result is filled in as A/Bs land: adopt or reject, with the numbers.

| # | Idea | TigerBeetle | xe today | Expected at 1M | Owner | A/B | Result |
|---|---|---|---|---|---|---|---|
| 9 | **The primary only orders**: ordering (prepare) split from applying it (commit) | [vsr/replica.zig:7307](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/replica.zig#L7307) primary_pipeline_prepare reuses the request as the prepare; [vsr/replica.zig:4398](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/replica.zig#L4398) commit_dispatch runs the commit stages after it; [state_machine.zig:1146](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/state_machine.zig#L1146) prepare | src-tl/xe/xe_pipe.tl xg_propose, xe_seal_block, xe_fin_poll: select, execute, seal and finalize all on L | L 7.3 -> ~1.0 serial; ~3.5-4 us/tx moves to other cores at the same CPU, +~0.05 of handoffs (8.5 ns a record in a CCD) | SCHED (TL_XE=4) | L as today vs L that orders only, seal and finalize in a forked sealer fed by an XR-ref ring: L's CPU per landed tx, exec and build windows, tx/s | design adopted (SCHED, xe_shard_exec.md option A, TL_XE=4): L keeps ordering, the kernel and x3's bookkeeping (0.2-0.4 us/tx); roots, emit, seal, finalize, keys, the block store and consensus bookkeeping leave L. A/B pending |
| 10 | **Prefetch a block ahead**, so execution never looks anything up | [state_machine.zig:1220](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/state_machine.zig#L1220) prefetch, [state_machine.zig:1381](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/state_machine.zig#L1381) prefetch_create_transfers (two rounds); [lsm/groove.zig:961](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/lsm/groove.zig#L961) prefetch_enqueue dedups | src-tl/xe/xe_x3.tl x3_pf_block, x3_ring_need, x3_spf_*: batched and deduplicated, but on L just before the kernel | -0.6 to -0.75 serial (ring and seen fill, records, cold fills); +0.05-0.1 parallel | SCHED | x3_ring_need and x3_pf_block inline on L vs for block N+1 in a pinned prefetch process in L's CCD: L's fill ns, exec window, L's CPU, tx/s | variant rejected (SCHED, 386fc444, N=3): a whole window prefetched then executed is 1.5-2.4x slower than the rolling pf 8 in the kernel and no gain in TL_XE=3 (x3_k_ns within spread). Prefetch in another process a block ahead: not tested yet |
| 11 | **Execute into memory; apply later**, off the op | [lsm/tree.zig:199](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/lsm/tree.zig#L199) put into the mutable table; compaction trails execution ([vsr/replica.zig:4481-4530](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/replica.zig#L4481-L4530)) | src-tl/xe/xe_x3.tl xe_hot_put, x3_put_bal, x3_put_nonce: the node-state inserts of emit on L | -0.6 to -0.65 serial (emit to a ~0.05 write-set append); +0.5-0.8 parallel for the apply | IFACE | xe_hot_put writing the node state on L vs appending to the write-set ring with a pinned apply process: emit ns, L's CPU, total CPU per tx | - |
| 12 | **A bounded pipeline of blocks in flight**: L never waits on the slowest stage | [config.zig:155](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/config.zig#L155) pipeline_prepare_queue_max = 8; [vsr/replica.zig:1937](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/replica.zig#L1937) on_request queues when the pipeline is full | L waits for r3's root before the seal: src-tl/store/state_r3.tl in memory, src-tl/node/state_disk3_xe.tl d3_xe_root over disk3; TL_XE_DEFER=1 in progress (ROOTS) | -0.69 serial (the root wait at 4 workers; 2.27 at 2) | ROOTS | TL_XE_DEFER=0 vs 1: L's root wait and exec window per tx, tx/s, close-to-root | - |
| 13 | **Pace background work per beat**, so the close stays small | [lsm/forest.zig:469-515](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/lsm/forest.zig#L469-L515) compact_trees_start: quota = div_ceil(input left, beats left) | src-tl/store/r3.tl r3_close_*; records stream early (xe_nst.tl xn_root_early), interior hashing unpaced | Close-to-root flat at ~400k-tx blocks; +~0.2 parallel on r3 (+6%) | ROOTS | r3_bench R=8 at 40k and 400k tx a block, paced vs unpaced: close-to-root ms, worker CPU per tx, identical roots | - |
| 14 | **Many transactions per request** (TigerBeetle: up to 8,189 events in a 1 MiB message; its clients coalesce) | [config.zig:159](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/config.zig#L159) message_size_max; [state_machine.zig:349-380](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/state_machine.zig#L349-L380) batch_max; src/clients/c/tb_client/batch.zig Batch.enqueue | src-tl/xe/xe_fe.tl xfe_json takes one call object (an array falls to the general path); txgen sends one transaction per POST | -9 to -10 parallel at 64 a request (kernel ~10 -> ~0.5, HTTP head ~1.1 per request -> ~0.02) | SHARD | JSON-RPC batches of 64 vs 1 on xe's fast path, the answers checked against the per-POST arm: front-worker user and sys us/tx, syscalls/tx, tx/s | - |
| 15 | **One io_uring enter per tick**, submit and wait, no epoll | [stdx/io/linux.zig:100-128](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/stdx/io/linux.zig#L100-L128) run_for_ns; [stdx/io/linux.zig:130-176](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/stdx/io/linux.zig#L130-L176) flush_submissions | src-tl/node/rpc_fw.tl fw_take and the worker's own epoll_wait each loop, then fw_rbatch and fw_sbatch: up to 4 syscalls a loop | -0.1 to -0.4 parallel (small beside row 14: the TCP stack's per-segment cost stays) | TPC | io_uring multishot receive and a single enter vs epoll (TL_FW_URING=2 vs 1), 6 front workers: syscalls and sys time per tx, p50 intake latency | - |
| 16 | **Order requests as they arrive**, not once per build | [vsr/replica.zig:1937-1995](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/replica.zig#L1937-L1995) on_request prepares at once or queues | src-tl/xe/xe_in.tl xin_drain, xin_role_a: admission between L's steps in the consensus process | -0.24 next to L, and answer p50 from up to a build (~300-400 ms) to one batch (< 1 ms) | SHARD | admission in the consensus process vs its own process (then shards): tx/s at one pipe 50k and four pipes 150k, answer p50/p99, L's CPU | adopted: admission in its own process, the default since 29a20b37; 105-106k against ~80k at TL_RPCW=6 and 8, all chains all_ok (SHARD, LAT50) |
| 17 | **Static allocation all the way**: nothing allocated or faulted after start | src/static_allocator.zig: init -> static, alloc asserts init; [message_pool.zig:254](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/message_pool.zig#L254) get_message from a fixed pool | src-tl/xe/xe_mem.tl plan, prefault and attach, tests/xe_mem; tl0c's run-phase allocation rule (errors 61 and 74) allows only first-use or growth blocks. ALLOC counted 5 such calls over tests/xe/big.sh (~1.5e-4 per tx) | -0.2 to -0.5 parallel in admission (~0.5 faults/tx at 0.3-2 us a fault); a flatter p99 once the copy-on-write overlay runs out (~35 s in) | ALLOC | every voter slot, the tip, the receipts ring and the bloom map at their limits at start vs main: faults per block per process, tx/s, block p99 | 0 calls after start in tests/xe/big.sh (from 5; ALLOC, not yet on main); tx/s A/B waiting for a box |
| 18 | **A hardware-speed checksum, checked once** | [vsr/checksum.zig:12-60](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/checksum.zig#L12-L60) Aegis128L as a MAC; [vsr/message_header.zig:108](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vsr/message_header.zig#L108) calculate_checksum | src-tl/net/bstore.tl bs_fnv: byte-serial FNV-1a, re-summed on every bs_read | -0.35 parallel in the block store writer (its measured 0.36-0.38 is ~4 cycles a byte), and the same on each verified read | ALLOC | microbenchmark bs_fnv vs a CRC32C word loop over 3.5 MB blocks, then the node with TL_BS_W=1: writer us/tx, block read latency | - |
| 19 | **Results as fixed cells**, receipts derived on read | [state_machine.zig:2976](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/state_machine.zig#L2976) execute_create writes fixed result structs in place; [tigerbeetle.zig:10-31](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/tigerbeetle.zig#L10-L31) 128 B extern structs | src-tl/xe/xe_par.tl 8 B result cells; src-tl/node/rpc.tl encodes and compresses receipt logs at commit | -0.38 on the validator's thread (log encoding ~0.4 -> a 16 B store); the store's bytes per tx to measure | IFACE | receipts encoded at commit vs derived from result cells and XR at read: validator-thread us/tx, RPC store bytes per tx, receipts answered identically | - |
| 20 | **Homogeneous batches**: the control plane out of the data-plane loop | [state_machine.zig:2561-2600](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/state_machine.zig#L2561-L2600) inline dispatch per operation | src-tl/xe/xe_kern.tl xe_tx over the hot segment; xe_close per block | none: xe already does it (kernel 0.085-0.115 us/tx) | SCHED | none: scripts/engine/xe_kern.sh pf 8 rechecks it after codegen changes | adopted (already in xe; SCHED 386fc444: one hot shape, 102 of ~1,170 instructions/tx are seen-probe calls tl0c can't inline) |
| 21 | **A VOPR over the pipelined topology** | [vopr.zig:379](https://github.com/tigerbeetle/tigerbeetle/blob/0aeb306561365e21b97775c729bfc439f6c16d72/src/vopr.zig#L379) options_swarm; src/testing/storage.zig fault probabilities | seeded DST for contracts, r3 against mpt_mem, xe_prop's 2,000 adversarial blocks; the VOPR over the real Simplex voter (6978e86a). None interleaves L, admission, the sealer and r3, or their ring capacities and crashes | none directly: the gate for rows 9-12, which deepen pipelines (E_GAS_SUM was such an ordering bug) | IFACE | the simulation at be06ba86 must find E_GAS_SUM within N seeds and pass at the fix; then rows 9-12 gated on 10k seeds without a root mismatch | - |

Rows 1, 3, 4 and 5 above apply to xe in memory as written; for xe their owners are SHARD (row 1: JSON-RPC batches) and TPC (row 1: io_uring), ALLOC (row 3), IFACE (row 4: finalize reading XR in place, TL_FIN_XR) and SCHED (row 5). In memory, row 4's gain is small: finalize's second decode already left L (section 0).

<!-- end: docs/EXEC_ENGINE.md; add new rows and sections above this line -->
