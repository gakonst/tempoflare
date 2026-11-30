# ENGINE: a tempolang node for 100k+ TPS on bloated state

Status: v1 (2026-11-26), design, cost model and M0 microbenchmarks (section 8, measured on m4-metal-large at 4f98d366, N=3; raw report docs/engine/microbench.md, scripts in scripts/engine/). Numbers marked *(est.)* are estimates that the M0 microbenchmarks replace; every other number cites where it was measured. Results only count from bench boxes (m4-metal-large, EPYC 9254, PM9A3 NVMe), never dev-georgios.

## 1. The target, in µs

The scoreboard workload is the txgen `tip20` preset at 50k offered tx/s (raise it for this engine), node on CPUS=0-7, MEM_CAP=24G, COLD=1, bloat10gf then bloat75gf.

- 100,000 tx/s on 8 cores is **80 µs of CPU per transaction in total**, every process included, and **10 µs of serial work** on whatever stage is serial.
- Rust tempo 1.19.0 (reth rev 31d05e14) is CPU-bound, not disk-bound: 1,437 core-s for 24,240 cold + 23,899 warm tx/s over 2×90 s, about **332 µs of CPU per transaction** on the bench box (REAL_STATE, derived). Its serial builder is ~11.6 µs/tx; intake (RPC + pool validation with an EVM pass per tx) is ~82 µs/tx (dev-georgios ratios, REAL_STATE.md:1086-1105). Beating it 4× means cutting total CPU per tx about 4×, not only the serial chain.
- disk2 at 0b4faae4: 7,236 cold / 7,194 warm vs Rust 24,147 / 23,814 (bench box, N=3, ba16da6e). Its validator main thread spends ~110-170 µs/tx: execution 68 (nonce ring/seen reads 21, root-ahead 18, block root 10, transfer ~19), selection 16.5, seal 7.7, finalization 6.5 (REAL_STATE.md:3490-3606, ratios). Even the in-memory node is 1.8× behind Rust (16,927 vs 30,678 on bloat1gf), so the shared path (select, execute, seal, finalize) must be rebuilt too, not only storage.

## 2. What one transaction touches

From source (pc_tip20.tl, handler.tl, pc_lg_nonce.tl, pc_lg_tip403_registry.tl):

- Reads: ~7-8 distinct keys: payer's pathUSD balance, sender and recipient token balances, recipient's TIP-403 receive policy, expiring-nonce seen[new], ring[ptr], seen[old], the sender account. Plus ~70 hot config reads that are constant across a block.
- Writes: ~5.75 slots per tx (2.75 balances, 3 nonce slots: insert, update, delete) plus ~3 shared writes per block (FeeManager balance, collected_fees, ring_ptr).
- The bench's working set is ~6k slots plus the 3M+3M nonce ring/seen maps. **The bloat (164M slots at 10 GiB, 1.68B at 100 GiB) makes the tries deeper and the store bigger; it adds almost no IO for this workload.** Rust reads 416 B/tx cold, 122 B/tx warm; disk2 ~2,300 reads/s cold. The device is not the cap at either size.
- Protocol ceiling: the expiring-nonce ring holds 3M entries, so sustained TPS ≤ 3M / validity window = 300k tx/s at txgen's 10 s.

Because the scoreboard workload is hot, the engine is also measured on a **cold-heavy workload** (senders and recipients drawn from the bloat holders) so the store design is tested where it matters: `WORKLOAD=cold` for scripts/storage/load.sh, stage100.sh and buildbench.sh, recipients uniform over the dump's unsignable holders and senders from its signable ones (docs/engine/coldload.md).

## 3. Design

```mermaid
flowchart LR
  RPC[front workers xF: HTTP/JSON/RLP decode, batched ecrecover] --> ADM[admission: nonce seen check, fee check, lane; issues io_uring prefetch of cold keys]
  ADM -- ready ring --> EX[sequencer + executor: select, execute on resident records, emit write set]
  EX -- write-set ring, streamed per tx --> RT[root workers xR: incremental subtrie hashes cached across blocks]
  EX -- block N closed --> NEXT[block N+1 executes at once on N's post-state]
  RT -- root N --> SEAL[sealer: receipts root, tx root, header, broadcast]
  SEAL --> PER[persister: WAL record + fdatasync on syncer; background merge to flat pages]
  ST[(flat radix-bucketed pages on NVMe + resident record table in shared memory)] <--> EX
  ST <--> RT
  PER --> ST
```

Every stage is a forked process on its own core, connected by SPSC rings in shared memory mapped before fork, futex to sleep (tl0 has no threads, atomics or CAS; every shared word has one writer).

1. **Store: flat hashed state in radix-bucketed 4 KiB pages + a resident record table.** On disk, keep the datadir v2 shape (records sorted by keccak(owner), keccak(slot); one read per cold key through a RAM page directory; no trie nodes stored below the bucket depth) and its import (bloat10gf in 82-101 s vs Rust 485-674 s). In memory, replace page caching with an open-addressed table of individual records in shared memory (hot records, absent keys, dirty records), after Bf-Tree's mini-pages (Hao & Chandramouli, PVLDB 17(11), 2024): with hashed keys, a page cache spends ~100× the memory per hot record. The executor reads records by direct probe, never a page decode or index search. Rejected: LSM (20-30× write amplification, trie needs a second keyspace), MDBX-style B+tree (reth: 8.07× import write amplification, 27.7 GB datadir vs 6.91), per-key log-structured hash index (13.5-27 GB of index at 100 GiB breaks the cap). Analysis: the storage-structures note. Built as `STATE_FILES=disk3` (store/v3_rt.tl under node/state_disk3.tl, the backend at layer 2): docs/engine/disk3.md.
2. **Cold reads off the serial path.** Admission knows every key a tip20 transfer will touch (balance slots from calldata, nonce slots from the tx) and issues io_uring batched reads into the record table before the tx is selected (303k 4 KiB reads/s per ring at QD64 measured; PM9A3 1.1M IOPS at QD32×8 jobs, p99 840 µs, ba16da6e). A miss at execution time is a bug-level event counted in the block line.
3. **Roots off the critical path entirely.** Root workers consume each tx's write set as it is produced (as reth's sparse-trie task does), keep per-bucket leaf and subtrie hashes cached across blocks (the nonce trie is dirty almost everywhere every block, so its hashes must stay resident), and finish shortly after the block closes. **Block N+1 starts executing on N's post-state while N's root is computed**; the sealer seals N when its root arrives. This is the pipeline the disk2 sealer lacked (it waited ~99 ms/block on its root; REAL_STATE c2abe93e) and needs propose/consensus changes (start from wip/seal2-defer b980a989).
4. **A serial chain of ≤10 µs.** Admission does classification, nonce validity and fee checks against resident tables, so selection is a ring pop. Execution of the tip20 transfer, fee and expiring-nonce path runs on exec's tables fed straight from the resident record table (dropping the second copy in store/state.tl), with the hot path specialized at build time (consts folded, gen0-generated precompile code, fixed slot-key derivations). Then, if needed, parallel execution reusing the replay's TL_PARX worker/committer machinery (par_ahead.tl; 16k Mgas/s replay) with commutative balance credits.
5. **Persistence off the critical path.** One logical WAL record per block (~40 B per write, fdatasync on the syncer process), delta layers in shared memory, a forked merger rewriting dirty buckets copy-on-write and flipping the superblock (all landed in disk2 M2 and under v2_dst).

## 4. Cost model per transaction at 100k TPS

| Stage | CPU µs/tx | Serial µs/tx | Bytes read | Bytes written | Syscalls/tx | Cores | Basis |
|---|---|---|---|---|---|---|---|
| RPC intake: HTTP, JSON, hex, RLP decode, tx hash, admission today | 8 *(target)*; ~60 today | 0 | ~300 B request | - | ~0.05 (batched reads/epoll) | in F | today ~60 µs node CPU/tx front+admission (REAL_STATE); 23 µs/admitted tx on a Hand (ARCHITECTURE.md). **The largest CPU item: needs a 7× cut** |
| Sender recovery, 8-way AVX-512 IFMA batch | 7.2 | 0 | - | - | 0 | in F | measured: 7.12-7.17 µs batched (batch 256), 28.3 µs one at a time; 1.09M/s on 8 cores |
| Admission: seen check, fee check, lane, prefetch | 1.5 *(est.)* + 3-5 per cold read | 0 | warm 0; cold ≤3×4 KiB | - | ≤0.05 (io_uring batch) | 1 | measured: a cold 4 KiB read costs 5.0 µs CPU on ext4/md, 3.3 raw+fixed buffers, 2.9 passthrough+fixed; a batched probe of a resident table ~8 ns (16 in flight), 0.12 µs one at a time |
| Selection | 0.5 *(est.)* | 0.5 | - | - | 0 | executor | |
| Execution (tip20 + fee + expiring nonce) | 5 *(target)* | 5 | resident | write set ~6×40 B | 0 | 1 (E later) | W5 fast lanes (node/handler_ft.tl, 8c9de921..9c378514): 12.17 -> 5.44 µs/tx serial for the 0x76 tip20 transfer in the in-memory builder, m4-metal-large N=5 (7.66 with roots; docs/PERF.md). Before: 18.2-18.3 µs/tx for 0x76 expiring-nonce transfers, 13.6 for EIP-1559; the ledger op itself is 3-5 ns, so >99.9% is the envelope (decode, nonce, fee, gas, receipts, overlay). **Needs 3.6× or parallel execution** |
| Write-set emit | 0.5 *(est.)* | 0.5 | - | ~240 B to ring | 0 | executor | |
| State root (streamed, deferred) | 3-6 | 0 | resident hashes | - | 0 | R=2-3 | measured keccak: 54 ns/permutation 8-way (532 B branch: 216 ns 8-way, 752 one at a time); est. 0.75 µs/dirty leaf 8-way with block sharing × ~6 leaves/tx. disk2 hashes ~59 times per slot (REAL_STATE 'M3 roots'): the engine must hash ~4 nodes per leaf |
| Receipts root, tx root, seal, broadcast | 2 *(est.)* | 0 | - | ~200 B | ~0 | sealer | |
| WAL + merge | 1 *(est.)* | 0 | - | ~240 B WAL (24 MB/s), merge amortized | ~0 (one fdatasync per block) | persister | measured: fdatasync 17 µs p50 overwriting a pre-written file (75 µs appending a growing one, so preallocate); sequential 1 MiB writes 5.5-8.2 GB/s |
| Consensus, finalization | 0.5 *(est.)* | 0 | - | - | ~0 | sealer | |
| **Total** | **~30 target; ~90 today** | **~6 target; ~20 today** | | | | **8** | |

So the design reaches 100k with ~40% of 8 cores and a serial chain of ~6 µs (cap ~160k), leaving headroom. Measured today the two items that break it are **intake (~60 µs/tx, must reach ~8)** and **serial execution (18.2 µs/tx in memory, must reach ~5 or run in parallel)**; storage IO, keccak and sender recovery fit with room (cold reads ~1-1.5 cores at 3 per tx, recovery 0.72 core, roots ~0.3-1 core).

The pipelined node's serial stages carry this split as budgets on their functions (// @budget lines on node/pipe.tl's session functions: target and ratchet in us/tx), checked against every box build bench by scripts/engine/budget.py: docs/engine/budgets.md.

## 5. Correctness by construction

- **Roots identical to Rust**: store/root DSTs against mpt_mem from scratch on every mode (as v2_dst), disk3-vs-full differential runs with identical root and commit lines (tests/node/state_disk3 after state_disk2), pinned-header and mainnet replays, alloy-trie recorded roots.
- **Typestate**: `session BlockPipe { Intake -> Selected -> Executed -> Rooted -> Sealed -> Committed }` per process; `session RdSlot` so a root before forked workers are joined is a compile error; `session Batch` for write batches; units for PageId, Epoch, LayerId, ByteOff; sealed PageOk for checksummed pages. Tokens don't cross forks: rings carry plain block ids, each process re-mints its own.
- **Properties and bugrev**: every bug found gets a bugrev case; crash/kill DST for WAL and merger; a property that a prefetch miss never changes results, only timing.

## 6. Top risks

1. A ≤6 µs serial execution is unproven: today's best is 12-13 µs/tx with protocol nonces. Fallback: parallel execution over TL_PARX.
2. The deferred-root pipeline touches consensus and follower verification; a follower must pipeline its verification the same way or it falls behind.
3. No threads or atomics: every handoff is a cross-process cache-line transfer; stages must batch (per 64-256 txs), not per tx.
4. Sender recovery may dominate total CPU (it was 11.6% of validator CPU at 60k in the in-memory node, PERF.md:90).
5. The scoreboard workload is hot; a cold-heavy workload must be benchmarked too, or the store is untested.
6. Nonce-trie churn makes root CPU scale with TPS; the 3M ring caps sustained TPS at 300k with 10 s windows.

## 7. Milestones (each ends with a bench-box N=3 scoreboard vs Rust, recorded in REAL_STATE.md)

- **M0**: this document's microbenchmarks on the bench box (NVMe, DRAM, keccak, MPT update, ecrecover, decode, execution per tx).
- **M1 store + roots**: STATE_FILES=disk3 benchable; resident record table, flat store, admission prefetch, streaming root engine; differential tests and DSTs pass; roots identical.
- **M2 pipeline**: deferred roots (N+1 executes while N roots), intake and classification off the serial chain. Target ≥40k.
- **M3 execution**: specialized hot path, parallel execution if needed. Target ≥100k at 10 GiB.
- **M4**: bloat75gf/100 GiB and the cold-heavy workload. **M5**: networked on AWS (scripts/netbench/aws.sh).

## 8. Microbenchmarks (M0)

Measured on one m4-metal-large (EPYC 9254 Zen 4, 24 cores, 4.03 GHz with 8 busy, L3 4×32 MiB, 6×64 GB DDR5-4800 on 6 of 12 channels, 2× Samsung PM9A3 in md RAID0 + ext4 as the scoreboard sets up), tempolang 4f98d366, N=3, medians. Raw report: docs/engine/microbench.md; scripts: scripts/engine/. CPUS=0-7 are 8 physical cores over 2 CCDs.

| Assumption | Measured |
|---|---|
| NVMe 4 KiB random read, io_uring O_DIRECT | QD1 60 µs p50 / 71 p99; one job CPU-bound at ~200k IOPS (5.0 µs CPU/read, 92% sys); 8 jobs 1.50M IOPS using all 8 cores; device ceiling 2.20M with 16-24 jobs (bench thread, ba16da6e: 8 jobs ~1.1M at QD32, p99 840 µs) |
| CPU per cold read by path (QD64, 1 job) | ext4 on md 4.99 µs; md raw 4.47; one raw NVMe 3.74; raw + fixed buffers + registered files 3.30; NVMe passthrough 3.30; passthrough + fixed buffers 2.93 |
| tempolang io_uring (store/uring.tl, buffered, cold, 1 core) | 176k reads/s at QD64, 188k at QD256, vs 14.8k pread |
| 16 KiB random reads | 172k IOPS on 1 core (86% of the 4 KiB rate); 8 jobs 7.9 GB/s, p99 2.4 ms |
| Sequential 1 MiB writes | 5.5 GB/s QD1, 8.2 GB/s QD32 |
| WAL: 4 KiB write + fdatasync | 75 µs p50 / 91 p99 appending (file grows); 17 µs p50 overwriting a pre-written file; O_DIRECT+O_DSYNC 14.5 / 64 |
| Page-cache hit, 4 KiB pread | 0.98 µs; 1.02M/s per core, 7.56M/s on 8 |
| DRAM dependent miss over 4 GiB | 113-116 ns with THP, 139-141 with 4 KiB pages; 14.8 ns within one CCD's L3; 16 in flight per core at no latency cost (128M loads/s); 8 cores × 16 chains ~0.9B loads/s; memcpy 20.9 GB/s 1 thread, 47 on 8 |
| keccak-256 (tempolang JIT, 1 core), single vs 8-way keccak256_many | 32 B 204 vs 68 ns; 136 B 383 vs 118; 532 B 752 vs 216; linear to 8 cores (~36M 532-byte hashes/s) |
| MPT update per dirty leaf *(est. from keccak)* | isolated 5.3 µs single-lane / 1.5 8-way; with block sharing ~2.5 / 0.75 |
| Sender recovery (secp256k1) | 28.3 µs one at a time; 7.12-7.17 µs batched 8-lane IFMA (batch 256); 1.09M/s on 8 cores; avx512ifma present |
| RPC decode per tx | not isolated in-tree; cited ~60 µs node CPU/tx front+admission (REAL_STATE), ~23 µs per admitted tx (ARCHITECTURE.md). W4 measures it |
| Execution per tx in memory (scripts/node-build/bench.sh, 1 core, 80k txs) | 0x76 expiring-nonce tip20 18.2-18.3 µs; EIP-1559 13.6; 20.4/14.2 with 8 CPUs; in-memory roots 1.7-2.9 µs/tx; seal + finalize 1.5-2.2; ledger op itself 3.1-4.9 ns |

Design consequences: own the device for cold reads (raw NVMe or passthrough with fixed buffers, batched), and keep them out of the executor (60 µs per dependent hop); put big tables on huge pages and probe them in batches; preallocate and pre-write the WAL; root hashing must be ~4 nodes per dirty leaf with 8-way keccak, not disk2's ~59; and the budget is won or lost in intake and the transaction envelope, not in the store.

## 9. Root engine contract (r3, W2)

One contract for the store (W1), the pipeline (W3) and the root engine; details and measurements in [engine/r3.md](engine/r3.md), code in `src-tl/store/r3.tl` (its header repeats this). All keys are keccak-hashed 32-byte keys; values are 32-byte big-endian.

- **Executor → engine** (ring writes, no hashing on the executor): `r3_start(R, inline, flush_ops)` once, before other shared state is mapped (workers fork there). Per write `r3_slot(owner, slot, value)` (zero deletes); `r3_acct(addr, nonce, balance, codehash, cc)` for every account whose fields changed and every new account (the engine owns storageRoot; cc zero = no TIP-1108 ext); `r3_delacct(addr)` drops the account and its storage (wipe + re-create = `r3_delacct` then `r3_acct`). A storage write to an account with no leaf and no `r3_acct` is an error. A producer that keeps its writes in xe's write set attaches it before the start (`r3_ws_attach`) and posts `r3_wsr(p, off, n)` per range instead of `r3_slot` per write: each worker applies its own nibbles' slot entries in place from the ring and key table (a kid's low nibble is its hashed slot's first nibble), ordered in its ring like any record, and the producer reuses a range only once `r3_ws_done(off + n)`. `r3_close(N)` ends block N (in order); block N+1's writes may follow at once. `r3_root(N, out32)` waits for root N: 0, or a worker's error. Every publish (`r3_slot`, `r3_acct`, `r3_delacct`, `r3_close`, `r3_stop`, `r3_kill_all`) takes an `R3Prod` first, which only `r3_prod(site)` makes in the process that started r3 (a MADV_WIPEONFORK word: a forked child of the producer halts there, exit 100; [engine/r3.md](engine/r3.md) "One producer").
- **Engine → store** (the provider, linked in, called inside the root workers): `r3p_sum(st, owner, key, d, out)` says what lies under the first d nibbles of key in the account trie (st 0) or owner's storage trie (st 1): EMPTY, one LEAF (key, value bytes), a NODE (branch depth b ≥ d, a sample key, the branch's 33-byte reference) or LEAVES, then `r3p_leaves(...)` lists them (≤ 4,096). It may answer from **any state at or after the engine's base** (the state at `r3_start`): the engine asks only about prefixes it never wrote. Workers are forked, so the store's mappings and fds must exist before `r3_start`.
- **Timing**: every `flush_ops` writes a worker hashes its dirty nodes below depth 4 (hot leaves wait for the close); the close does the rest once. Bench box (m4-metal-large, governor performance, N=3, R=8, 40k tx per 400 ms block, flush 16,384): worker CPU 4.72 / 5.43 / 5.63 µs/tx without bloat, at the 10 GiB and the 100 GiB shape (budget 6), close-to-root 12 / 14 / 14.5 ms; flush 8,192 trades ~8% more CPU for 7-10 ms ([engine/r3.md](engine/r3.md)).

## 10. 1M tx/s model

Status: plan (2026-11-29). It sets budgets for disk3's read, commit and root paths, and for the rest of the node around them, at 100k, 300k and 1M tx/s. The milestones go in that order: a **verified** 100k (every run's chain imported by a full validator, scripts/engine/xe_box.sh verify), then 300k, then 1M. The engine is xe over disk3 (STATE_FILES=xe XE_COLD=disk3): xe's arenas are the hot tier and disk3 is the cold tier under them. At 10 GiB and at 75 GiB it must land what xe lands in memory, so the cold tier may cost nothing on the leader. Measured numbers give their commit and document. Budgets and derived figures are marked *(est.)*.

**Today, measured.** These are the reference points the table below starts from:

- disk3 M2f at 630a535a: 39,407 cold at 10 GiB / 50k offered and 38,119 at 75 GiB / 150k. Node CPU is 112 µs/tx at 10 GiB / 50k (docs/REAL_STATE.md, "m4-metal-large at 630a535a, disk3 M2f").
- xe over disk3 with disk3's intake (TL_XE_SRC=0 TL_V3_PF=4, the harness default since 03b98a4c): 50,325 included at 150k. L, the leader's serial thread, spends 10.74 µs/tx, of which execution is 0.96 and decode 0.29. Node CPU is 123 µs/tx (docs/REAL_STATE.md, "Where xe over disk3 beats disk3", 06f51f65).
- The per-process profile in the same section (335d47ea) puts x3's execution on L at 0.88 µs/tx. disk3's split mempool admission costs 17.48 µs/tx off L, the front workers 24.0-24.4, and the forked readers, r3 workers and stager 20.1-20.9.
- With the T14 fast path, the mempool process costs 8.9 µs/tx (8.6-9.5). That path is on a branch, not on main (docs/engine/disk3_profile.md, "Admission's fast path at T14").
- The stager and its apply children cost 17.1 / 19.0 µs/tx at 50k / 150k (docs/engine/disk3_profile.md at 2bca3f18). r3's workers cost 3.4-4.0 µs/tx on the bench (docs/EXEC_ENGINE.md, ROOTS, cdb82b8e) and 6.8-7.9 in the node (2bca3f18).
- xe in memory: L costs 7.31 µs/tx at MEM_CAP=24G (docs/REAL_STATE.md, "Admission's account indexes as the kernel's"). A ~78k run at 150k is unverified and not yet in docs/REAL_STATE.md.
- Networked, on 4 AWS validators: 25.6-26.2k included (docs/engine/netbench_gap.md, "Committed copies" and "Speculative builds"); a later run reached ~27k. W6's netprof profile (scripts/netbench/netprof.py, not yet written up in docs/REAL_STATE.md) puts the network path at ~1.9 µs/tx on the consensus thread, 0.75 of it the cipher. It also gives ~205 B (ch3, block parts) and ~226 B (ch6, gossip) per transaction per peer copy.

**Machines.** Today's numbers come from an 8-core node on the bench box (EPYC 9254), with txgen on the box's other cores. The table assumes:

- 100k: the scoreboard's CPUS=0-7, so a budget of 80 core-µs/tx and 10 µs/tx on L.
- 300k: the whole 24-core box, with txgen on another box. That is 80 core-µs/tx and 3.3 µs/tx on L.
- 1M: a box with 32 or more physical cores *(est.)*. At 1M, each core-µs per transaction is a whole core, and L has 1.0 µs/tx.

### 10.1 Budget per stage

Each cell holds L µs/tx / parallel core-µs/tx / cores. Cores = parallel core-µs × rate, plus L's share. L is the one serial thread. The consensus thread is separate from it at 300k and 1M (10.6). Every budget is *(est.)*.

| Stage | Today, measured (L / parallel) | 100k | 300k | 1M |
|---|---|---|---|---|
| Front: HTTP, JSON, decode, hashes, sender recovery | 0 / 24.0-24.4 (335d47ea); recovery is 7.0-7.4 of it at full batches | 0 / 20 / 2.0 | 0 / 12 / 3.6 | 0 / 9 / 9.0 |
| Admission: dedup, seen, fee and balance check, pool, ready mark | disk3: 0 / 17.5 (335d47ea), 8.9 with the T14 fast path (branch). xe's intake: 0.8 on L (TL_XE_SRC=1, unverified) | 0 / 2.0 / 0.2 | 0 / 1.5 / 0.45 | 0 / 1.0 / 1.0, sharded by sender |
| Selection and ordering on L | 0.29 decode (06f51f65). disk3: decode 1.81, selection 1.6-1.9 | 0.3 / 0 / 0.03 | 0.1 / 0 / 0.03 | 0.05 / 0 / 0.05 |
| Pre-execution and prefetch | ring fill 1.44 of L's wall time (06f51f65). disk3 admission: pre-execution 4.8 and state reads 6.1, inside its 17.5 | 0.5 / 2.0 / 0.25 | 0.2 / 1.5 / 0.5 | 0 / 1.0 / 1.0 |
| Execution: fill, kernel, emit | 0.88-0.96 on L. The kernel alone is 0.095-0.115 (xe_kern). In memory, L's exec window is 4.29: records 0.60, fill 0.65, kernel and keys 0.26, emit 1.19 (87be2ba) | 2.0 / 0 / 0.2 | 0.8 / 0.5 / 0.4 | 0.1 / 1.5 / 1.6, in lanes (10.5) |
| State reads, resident (xe arenas, record table) | 4.83 on L with xe's intake, 1.19 in disk3 (335d47ea) | 0.5 / 1.0 / 0.15 | 0.1 / 0.5 / 0.2 | 0 / 0.3 / 0.3 |
| State reads, prefetched (made resident by admission) | inside admission's 6.1 (disk3) | 0 / 1.0 / 0.1 | 0 / 0.75 / 0.2 | 0 / 0.5 / 0.5 |
| State reads, cold (device) | 0.003-0.07 reads/tx cold, up to 0.33 warm (M2f), 0.92 for xe at 75 GiB warm (X1). Each read costs 2.9-5.0 µs of CPU (section 8) | 0 / 3.3 (≤ 1 read/tx) / 0.33 | 0 / 1.65 (≤ 0.5) / 0.5 | 0 / 0.83 (≤ 0.25) / 0.83 |
| Write-back and commit: WAL, stager, merges | stager 17.1-19.0 (2bca3f18). In disk3's pipeline, L's finalize.commit is 2.2-2.5 and attach.keep 1.7-3.2 (budgets.md) | 0.5 / 6 / 0.65 | 0.2 / 3 / 0.95 | 0.05 / 2 / 2.05 |
| State root (r3) | L 1.43-1.53, of it the r3 wait ~0.8 (in memory, 87be2ba). Workers 3.4-4.0 on the bench, 6.8-7.9 in the node | 0.3 / 5 / 0.53 | 0.1 / 4 / 1.2 | 0.02 / 3.5 / 3.5 |
| Receipts root, tx-list root, bloom | ~0.7 receipts root on L (in memory). ~0.9 on the sealer on the box (exec_iface.md) | 0 / 1.0 / 0.1 | 0 / 0.9 / 0.27 | 0 / 0.8 / 0.8 |
| Block build, seal, finalize, block store | seal 0.75 and finalize ~1.2 on L (in memory, 87be2ba). The block store writer runs off L at 0.36-0.38 (TL_BS_W=1, 88e77ad) | 1.0 / 1.0 / 0.2 | 0.3 / 1.0 / 0.4 | 0.05 / 0.5 / 0.55 |
| Network: gossip, block parts, cipher, consensus | ~1.9 on the consensus thread, cipher 0.75 of it (netprof). ch3 ~205 B and ch6 ~226 B per transaction per peer copy | 0, consensus thread 1.0 / 1.5 / 0.25 | 0, consensus thread 0.5 / 1.5 / 0.6 | 0, consensus thread 0.2 / 1.5 / 1.7 |
| Verify on followers | 14.7-14.9 µs/tx sequential on AWS (netbench_gap.md), against the builder's 11.1 (state_iface.md 8.4) | follower's thread 8, plus the parallel rows above | 3 | 1.0 |
| **Total** | **L 10.74; node 123 core-µs/tx** (06f51f65), 112 in M2f | **L 5.1; 44 core-µs; ~5 of 8 cores** | **L 1.8; 29 core-µs; ~9.3 of 24** | **L 0.27 plus 0.73 reserve; 22.4 core-µs; ~24 cores** |

What the table says:

- **100k is a CPU problem.** At 123 µs/tx, the 8 cores run out near 65k. L's 10.74 µs/tx already fills the whole 10 µs serial budget, though at 50k it is only half busy. Four items carry the cut to ~44 µs/tx:
  - the stager, 17-19 to 6;
  - disk3's admission, 17.5 to 2 (the T14 fast path's 8.9 is not enough on its own);
  - the front workers, 24 to 20;
  - r3 in the node, 6.8-7.9 to 5, its bench cost.

  L has to reach ~5 µs/tx to leave headroom. The largest pieces are its own store reads (the ring fill's 1.44, and the 4.83 with xe's intake), finalize and seal.
- **1M is a serial problem.** L goes from 10.74 to 0.27 µs/tx. Execution, the fill and the emit leave L for lanes (10.5). L reads no state. Roots, commit and seal reach L only as one record per slice or per block. The network leaves L and the consensus thread.
- **Sender recovery is a floor.** 7.1 µs/tx on 8-lane IFMA (section 8) is 7 cores at 1M, on every validator. It is a third of the 1M total.
- **The protocol caps throughput before the node does.** The expiring-nonce ring holds 3M entries, so sustained TPS ≤ 3M / validity window (section 2). That is 300k at txgen's 10 s windows. The 300k bench needs windows shorter than 10 s. 1M needs windows ≤ 3 s (2 s for margin) or a larger ring, which is a protocol change. Sizing, costs and the options are in 10.9.

### 10.2 The read path

**Lookups per transaction.** A tip20 transfer reads 8 keys (section 2):

- the sender's account;
- the payer's fee-token balance;
- the sender's and the recipient's token balances;
- the recipient's TIP-403 receive policy;
- ring[ptr], seen[old] and seen[new].

About 70 hot config reads per block are constant. The three nonce keys are always resident: xe's ring and seen table are the hot tier and name every live seen slot (xe_state_iface.md, "Expiring nonce"), so they never miss. The other five can be cold.

In memory, the kernel touches 0.4-0.8 DRAM lines per transaction (8 B seen cells, docs/EXEC_ENGINE.md). The record table adds an index cell and an entry per key, so ~16 lines, ~1 KB/tx. At 1M that is ~1 GB/s of DRAM against the box's 47 GB/s. As section 8 says, the cost is latency on whoever waits, not bandwidth. That is why no key is read on L.

**Hit rates.** Device bytes per transaction ÷ 4 KiB gives reads per transaction. Spread over the five cold-capable lookups, that gives the miss rate. The device counters also count the stager's merges, so these are upper bounds on misses.

| Run (device B/tx) | reads/tx | hit rate over the 5 lookups |
|---|---|---|
| disk3 M2f, 10 GiB 50k cold (14) | 0.003 | 99.9% |
| disk3 M2f, 75 GiB 150k cold (300) | 0.073 | 98.5% |
| disk3 M2f, 75 GiB 150k warm (1,335) | 0.33 | 93.5% |
| xe over disk3 X1, 10 GiB 150k warm (1,057) | 0.26 | 94.8% |
| xe over disk3 X1, 75 GiB 150k warm (3,771) | 0.92 | 81.6% |
| **Budget *(est.)*: 100k / 300k / 1M** | **≤ 1.0 / ≤ 0.5 / ≤ 0.25** | **≥ 80% / ≥ 90% / ≥ 95%** |

The budget is per transaction, so it is the same at 10 GiB and at 75 GiB. What changes with size is the memory needed to meet it.

On the scoreboard workload the working set is ~6k slots plus the nonce maps, so the hit rate depends on eviction and warm-up, not on capacity. The 75 GiB warm drop (3.8 KB/tx warm against 0.3 cold) is a bug to fix (ADMIT, W1). The hot tier is too small for it to be a capacity limit.

On the cold-heavy workload (coldload.md), recipients are uniform over the holders, so the hit rate is about the resident fraction of the state:

- At 160 B per slot entry, the record table's 4 GiB at MEM_CAP=24G holds ~27M entries. That is 16% of 10 GiB's 164M slots and ~2% of 75 GiB's ~1.26B *(est., between 10 GiB's 164M and 100 GiB's 1.68B)*.
- A cold-heavy transaction therefore costs ~2 device reads: the recipient's balance, and its receive policy, absent for almost every account.
- A resident set of the TIP-403 registry's nonzero slots answers the absent policy without IO. That leaves ~1 read/tx.
- At 1M that is ~1M IOPS, the measured 8-job limit of the bench box's two NVMe devices (1.1M at QD32, p99 840 µs). Cold-heavy at 75 GiB therefore caps at roughly device IOPS ÷ reads per transaction, ~0.5-1M tx/s per box *(est.)*. 1M cold-heavy needs more devices, or a compact resident balance index: ~40 B per slot, which fits 10 GiB (~6.6 GB) and not 75 GiB under 24 GB.

**Prefetch driven from admission.** Admission knows every key a hot-shape transaction touches before it is selected:

- the sender (recovered in the front);
- the fee token and the transfer token (from the transaction);
- the recipient (from the calldata);
- the replay hash, and so its seen key.

General-tier operations name theirs through footprints (xk_intern_fp, xe_state_iface.md). Admission does four things with each admitted transaction:

1. Probes the resident tier in batches of 16 (v3t_afind_many / v3t_sfind_many, disk3.md section 5).
2. Sends the misses as one io_uring batch from an IO worker of its own. Raw NVMe or passthrough with fixed buffers costs 2.9-3.3 µs of CPU per read (section 8). That is ~1 core at 1M and 0.25 reads/tx.
3. Pins the filled entries: v3_rt's xe-owned mark, never evicted while a ready record names them.
4. Puts the record on the ready ring only once every key is resident.

L and the lanes see only ready records. A device read at p99 840 µs completes long before the next 300-400 ms block takes the record, so readiness delays a transaction by at most one block.

**On a miss.** A key can still be found non-resident when the lanes fill. Examples: a system or precompile key, a general-tier key without a footprint, or the first block after a restart. When that happens:

- The transaction is flagged and deferred to the next block, as xe_par_block's flags are.
- Its keys are posted to a forked reader (d3_fv_post), so they are resident next time.
- The miss is counted in the block line.

L never issues a device read. Today it does: the ring fill's 1.44 µs/tx and the block prefetch under TL_V3_PF=4.

A follower cannot defer: it executes the block it is given. It prefetches from the block parts as they stream in (10.6). Its own admission already made the gossiped copies' keys resident.

### 10.3 The commit path

The write set is the only record of a block's writes: ~5.75 entries per transaction of 72 B (a 40 B entry plus the 32 B old value), so ~414 B/tx (xe_state_iface.md). At 1M:

| Stream | Bytes per tx | At 1M | Against |
|---|---|---|---|
| Write-set ring in memory | ~414 B | ~414 MB/s | 47 GB/s memcpy on 8 cores (section 8) |
| WAL, ~40 B per write, appended per block, one fdatasync on the syncer | ~230 B | ~230 MB/s sequential | 5.5-8.2 GB/s sequential writes; fdatasync 17 µs on a pre-written file (section 8) |
| Merges of the nonce region: a 3M ring and 3M seen entries turn over every 3 s at 1M | *(est.)* ~250 MB per merge | ~125 MB/s at one merge every 2 s | |
| Merges of balance pages | scoreboard: a few thousand hot slots; cold-heavy: up to one 4 KiB page per balance write | merge interval chosen so merge writes stay ≤ ~1 GB/s *(est.)* | unmerged deltas stay resident as delta layers |

The rules:

- **Off L, batched, append-only.** L's whole part is O(1) per slice and per block: d3_block_ws registers the range by offset and count, and d3_commit hands it to the stager. From the range and the key table, the stager builds the WAL record and the delta layer, so nothing hashes or stages a key twice (state_iface.md sections 3-4). Today the commit costs L 2.2-2.5 µs/tx (finalize.commit) and the keep another 1.7-3.2 in disk3's pipeline. The budget at 1M is 0.05.
- **The stager splits by key nibble.** Today it costs 17-19 µs/tx: d3x_apply's kernel time, v2l_scmp, rlp_copy_s, pf_fs_addp and v2_put_slot_h. On the xe path most of that goes, because the stager reads the write-set range and the key table instead of re-staging every write. Whatever is left is split, as r3's workers are, by the first nibble of the key's hashed slot (a kid's low nibble).
- **No thread over its budget.** At 1M the stager's 2 core-µs/tx run as 8 shards, each building its own part of the delta layer and its own WAL segment at ~0.25 of a core. The commit record joins the segments' ends under one fdatasync. The other roles:
  - r3: 3.5 core-µs over 16 workers, ~0.22 each;
  - admission: 1.0 over 4 shards;
  - lanes: 1.5 over 8;
  - front workers: 9 over 12, ~0.75 each;
  - IO: 0.83 over 2 workers;
  - L: ≤ 1.0 µs/tx, with 0.27 planned.

### 10.4 The root path

**Keccak per transaction.** About 15 at the hot shape *(est.)*:

| Where | Hashes per tx | Basis |
|---|---|---|
| Front: tx hash, signing hash, replay hash, seen key | 4 | xe_fe.tl, 0.44 µs 8-way (EXEC_ENGINE.md, ADMIT) |
| New keys: the new seen slot's key (accounts' keys are cached) | ~1 | xk_intern, 63 ns 8-way (EXEC_ENGINE.md section 2) |
| State trie (r3) | 7-8 | r3.md: 7 without bloat, 8 at the 10 and 100 GiB shapes, hash-ahead every 16,384 writes |
| Transactions trie and receipts trie | ~2.2 | a leaf plus a share of the branches above it, in each ordered trie |

At 1M that is ~15M hashes/s. 8-way keccak costs 68-216 ns per hash from 32 to 532 B (section 8), so ~2-3 cores of keccak alone. The state trie takes ~1.8 of those. r3's measured 3.4-4.0 µs/tx include its walks and branch encoding. The plan:

- r3 takes 3.5 core-µs/tx at 1M, over 16 workers (one per nibble).
- The sealer's two ordered tries take 0.8, run as two tries on two cores, each split below its shared top levels.

**Deferred, pipelined roots.** The steps for each block:

1. L posts r3's WSR records per lane slice as the block runs. The phase-A nonce entries are final at once, which is most of the trie churn, so r3 hashes ahead. Balances and the block's accumulators go out at the close.
2. L calls r3_close(N) and starts block N+1 at once.
3. The sealer, not L, waits on r3_root(N). It builds the receipts root, the tx-list root and the bloom from the XR refs and the kernel's results (xe_seal), then seals.

For L, the root is a hand-off. Its budgets are attach.wait = 0 (budgets.md) and 0.02 µs/tx at 1M. Today L waits ~0.8 µs/tx in memory and 2.4-2.5 at 24G with xe's intake (EXEC_ENGINE.md).

r3 must close each root within a block interval, so roots never back up. Close-to-root is 10.1-12.3 ms at 40k-transaction blocks on the bench (cdb82b8e). At 1M with ~400k-transaction blocks, hash-ahead keeps it to the hot leaves and the top levels, ≤ ~50 ms *(est.)*. Followers compute their own root the same way and compare at the seal.

### 10.5 Parallel execution

At 1 µs/tx of serial time, execution on L does not fit. The serial kernel is cheap: 0.095-0.115 µs/tx, ~11% of a core at 1M. What surrounds it is not: today x3 spends 0.88-0.96 µs/tx on L, and in memory the records, fill and emit cost another ~2.4.

So at 1M the lanes do the work and L only orders it. The model is xe_par_block (xe_parallel.md), streamed by slice:

- **Lanes partitioned by sender.** Each lane is a pinned process forked once, owning a range of account indexes and a range of seen-table cells. Every debit of an account comes from its own transactions, because on the hot shape the fee payer, the sender and the transfer source are the same account. For each slice of the block (~16k transactions *(est.)*), a lane:
  - fills its senders' records from the resident tier;
  - runs phase A in block order, against the committed balances less its own earlier debits;
  - sends credits as commutative deltas to the recipient's owner lane;
  - takes each nonce at ring slot ring_ptr + j, known ahead;
  - after the merge check, writes its final values (phase B: evictions before inserts) and emits its slice of the write set to its own ring.
- **A deterministic merge.** A transaction is flagged when the conservative check fails: credits ignored, the zero-balance rule, the nonce exclusions (xe_parallel.md conditions 1-5). Every flag depends on the block and the committed state alone, not on the number of lanes, so a verifier with any lane count reproduces the builder's result. The builder defers a flagged hot transaction or moves a flagged general one to the serial segment, so its own blocks carry no flags. tests/xe_prop and tests/xe_par check parallel against sequential execution, with P = 1, 2, 3 and 8.
- **Measured.** xe_par_block costs 2.3-2.5× the serial kernel's work at P=1 (three passes). It runs 2.0-2.1× faster than serial at P=6 within one CCD and only 1.35-1.39× at P=8 across CCDs, where the barrier wait reaches ~350 µs per 20k block (xe_parallel.md, 4d0cbfa). So the lanes stay within a CCD, and credits that cross CCDs are batched per slice.

  The kernel's own speed is not the reason for lanes. The reason is to move the per-transaction fill, emit and record work off L. At 1M that is 1.5 core-µs/tx over 6-8 lanes *(est.)*.
- **What stays serial on L.** Taking ready refs and assigning positions, 0.05. Dispatching slices and deciding at the barriers: the first flag, and the overflow checks on the fee manager and collected fees (~0.6-0.8 µs per barrier, two per slice). The block's accumulators (ring_ptr, the fee manager's balance, collected_fees), once per block. The write-set range and r3's WSR records, O(1) per slice. The seal record, once per block. That totals ~0.27 µs/tx.

  The 0.73 µs/tx left is the reserve for the serial general tier. That allows, for example, ≤ 5% of transactions at ≤ 10 µs each *(est.)*. Everything past that has to reach the lanes through footprint scheduling (xe_parallel.md, "Footprint scheduling", model only today).

At 100k, serial execution on L fits: the budget is 2.0 µs/tx against 0.88-0.96 today. Lanes are not on the path to a verified 100k; they are what 300k and 1M need.

### 10.6 Network

| | Per tx per peer copy | 1M, 4 validators | 1M, 10 validators |
|---|---|---|---|
| Block parts (ch3), leader to each peer, full transactions | ~205 B | 1.64 Gbps per peer; 82 MB per 400k-tx block | the same per peer |
| Block parts with short ids (8 B per transaction) *(est.)* | ~8-16 B | 64-128 Mbps per peer | the same |
| Gossip (ch6): each validator sends its own RPC's transactions once to each peer | ~226 B | 0.45 Gbps per link (250k tx/s each) | 0.18 Gbps per link |
| Leader egress, full parts / short ids | | 6.3 / 1.7 Gbps | 16.4 / 2.8 Gbps |

The changes, with budgets *(est.)*:

- **Short ids in block parts.** Validators always gossip (TL_GOSSIP_DEEP=0 is the harness default, netbench_gap.md), so every peer already holds almost every transaction a block names. A block part then carries the ordered ids and fetches only what is missing. Shipping full transactions puts 1.64 Gbps per peer on the leader at 1M.
- **Parts streamed during the build.** The order of a slice is final once L assigns its positions, so its part goes out while the lanes execute it. A follower starts prefetching and verifying it on arrival, and the header and roots follow at the seal. Sent after the seal, a full 400k-transaction block takes ~330 ms per peer at 2 Gbps. PERF.md row 1c already measured ~50 ms from proposal to a peer's verify start at 2-3 MB.
- **The cipher in parallel, one stream per peer per core.** ChaCha20-Poly1305 on generated code seals 16 KiB in 14.0-15.8 µs, ~1.1 GB/s per core (ARCHITECTURE.md). At 1M with short ids, a validator seals ~170 MB/s of gossip and opens ~170 MB/s: ~0.3 cores, ~0.9 for a leader shipping full parts. Today the cipher's 0.75 µs/tx runs on the consensus thread, which would be 0.75 of one core at 1M. Sealing one message for N peers on a pool took a 2.3 MB block to 9 peers from 15 to 3 ms (f3250be, parked, PERF.md).
- **The consensus thread.** Votes, certificates and the block's framing stay on it, all per block. Per-transaction work leaves it: 1.9 µs/tx today, ≤ 0.2 at 1M.

### 10.7 Verify on followers

A follower runs the same stages as the leader except intake: the lanes, r3 with a root comparison at the seal, the stager. Its serial thread has the leader's budget, 1.0 µs/tx at 1M. The transactions it received by gossip were already recovered and admitted, and their keys made resident, by its own admission. Only a transaction it never received is fetched and recovered at verify time.

Today verification is sequential: 14.7-14.9 µs/tx on AWS (netbench_gap.md). disk3 vetoes TL_PAR's workers (if_par_veto, state_iface.md section 8). The xe verify path (block to records, segment split, fill, xe_par_block, root compare, the reject path) is not built yet (state_iface.md 8.4).

### 10.8 Who owns each gap, and the next steps toward a verified 100k

| Lane | Gaps it owns (10.1-10.7) | Next 3 steps toward a verified 100k |
|---|---|---|
| W1 disk3 store | Cold reads and hit rate; pinning prefetched entries; no device read on L | 1. d3_block_ws by a digest index instead of the scan of 1,040 pending slots (372,646 instructions, state_iface.md 8.4). 2. d3_fill_ahead answered by a forked reader, so L's store reads (ring fill 1.44 µs/tx) go to 0. 3. Device reads at 75 GiB warm back to the cold phase's ≤ 0.3 KB/tx (with ADMIT), with the hit rate printed in the block line |
| W2 r3 roots and stager | Stager 17-19 → 6 → 2 core-µs; r3 in the node 6.8-7.9 → 5 → 3.5; close-to-root within a block | 1. The stager builds from xe's write-set range and key table (d3_commit) with no re-staging, measured in the xe-over-disk3 bundle. 2. The stager split by key nibble into ≥ 2 shards, A/B. 3. Find why r3 costs 6.8-7.9 µs/tx in the node against 3.4-4.0 on the bench |
| W3 pipeline and propose | L's stage budgets; no r3 wait; finalize and seal off L | 1. budgets.md's stage budgets measured on the xe-over-disk3 bundle, with attach.wait at 0. 2. Block N+1 executing before N's seal in xe over disk3, A/B. 3. Finalize (1.2 µs/tx) and the store commit moved off L |
| W4 disk3 intake and admission | Admission 17.5 → 2 core-µs; admission-driven prefetch and the ready mark | 1. Land the T14 fast path (8.9) once the RPC hold is retuned for it, then rerun the A/B. 2. Admission sharded by sender (admission_shards.md), A/B. 3. Admission's key list issued as one prefetch batch, with the record readied once its keys are resident |
| W5 execution | Front workers 24 → 20 core-µs (recovery in full batches, parse, the send path); the nonce feeder | 1. Recovery in batches of ≥ 8 at every offer (TL_FW_RQ_US), so it stays at ~7 µs/tx. 2. A parse and send-path cut in the front workers (6-10 and ~8 µs/tx today, disk3_profile.md). 3. A per-stage profile of the front at 100k offered, with txgen on another box |
| W6 network | Consensus thread 1.9 → 1.0 µs/tx; the cipher on a pool; short ids; streamed parts | 1. Write the netprof profile (1.9 µs/tx, cipher 0.75, ch3 ~205 B, ch6 ~226 B) into docs/REAL_STATE.md with its runs. 2. Per-peer cipher on a pool (f3250be), A/B on AWS. 3. An AWS run offering more than ~26k sends/s, so the node rather than txgen is the cap |
| W7 verify | Verification 14.8 → 8 µs/tx on the follower's thread; verifier workers | 1. Verifier workers over d3w_* with the veto lifted per fork, A/B, with merge µs/tx on the verifier. 2. xe's verify driver under D3_XE=1 (with W8). 3. Verify µs/tx per stage on AWS |
| W8 xe over disk3 and L's budget | L 10.74 → 5; verified rows; matching xe in memory at 10 and 75 GiB | 1. The X1 cells at 03b98a4c's defaults, each run's chain imported by a full validator (xe_box.sh verify): the first verified xe-over-disk3 rows. 2. L's split per stage at 150k against 10.1's budgets, cutting the ring fill and the r3 wait first. 3. xe in memory against xe over disk3 at the same commit and offer, at 10 and 75 GiB, so the cold tier's cost on L is measured rather than assumed |
| ADMIT (xe) | xe's intake verified; admission off L; the 75 GiB warm read drop | 1. The E_GAS_SUM fix (publish the head's facts after the gas table is set), with a full-validator import of each run. 2. Admission in its own process, reading only xe's arenas. 3. The 75 GiB warm drop (3.8 KB/tx warm against 0.3 cold, X1) |
| SHARD (xe) | Lanes at 300k and 1M (10.5) | Not on the 100k path. For 300k: 1. xe_par_block re-measured on the 8 B seen cells at P = 4-6 within one CCD. 2. Lanes owning the fill and the emit, not only the kernel, in the bench. 3. The segment rule shared with W7's verify driver |
| LAT50 (xe) | xe trailing disk3 M2f at 50k by 17-19% (block p50 ~345 against ~259 ms, X1) | 1. Find what sets xe's block p50 at 50k: the cadence or the build. 2. One-sender answer latency (47e11a2e's test) as a gate. 3. The 50k X1 cells rerun and verified |
| IFACE (xe) | One writer per key across the tiers; the hand-over | 1. The phase-1 differential (STATE_FILES=disk3 against STATE_FILES=xe XE_COLD=disk3: every root and result identical) in the tests. 2. Phase 2: the general tier writes into xe's write set. 3. xe_st's regions in xe_mem's plan |
| SCHED (xe) | Execution on L ≤ 2.0 (100k) and ≤ 0.8 (300k) µs/tx; the general tier | 1. The emit cut: 1.19 to ≤ 0.5 µs/tx. 2. transferWithMemo on the hot shape (55.5% of public-mix's transactions). 3. Footprint scheduling taken from the model to the kernel |

### 10.9 The expiring-nonce ring

**The rule.** NonceManager::check_and_mark_expiring_nonce (tempo crates/precompiles/src/nonce/mod.rs, TIP-1009, TIP-1093; examples/precompiles/nonce.tl, node/handler_ft.tl hd_ftn_mark) writes each expiring-nonce transaction's hash at ring[ptr] and advances ptr, wrapping at CAP = 3,000,000 (T11+; 300,000 before). The slot it overwrites holds the hash written CAP transactions earlier, and if that hash's valid_before is still after the block's timestamp the transaction is invalid (ExpiringNonceSetFull) and ptr stays. valid_before - now may be up to MAX_EXPIRY_SECS = 300.

**The cap.** At a sustained R expiring transactions a second the ring comes round every CAP / R seconds, so every transaction needs valid_before - now ≤ CAP / R. With integer seconds (valid_before = floor(signing time) + W, block times floor of real time) a window of W s sustains exactly R ≤ CAP / W:

| window W | sustained cap | margin at 200k / 500k / 1M |
|---|---|---|
| 300 s (the protocol's maximum) | 10,000 tx/s (TIP-1093's sizing) | none |
| 25 s (public-mix preset) | 120,000 | none |
| 10 s (tip20 preset) | 300,000 | 1.5x / none / none |
| 4 s | 750,000 | 3.75x / 1.5x / none |
| 3 s | 1,000,000 | 5x / 2x / 1.0x |
| 2 s | 1,500,000 | 7.5x / 3x / 1.5x |

Past the cap the ring does not degrade gracefully: the slot at ptr refuses every expiring transaction until its hash expires. One slot is enough, so the cap is set by the longest window in the last CAP transactions, not the mean: the protocol sustains 10k tx/s for any mix, and more only while no transaction in the ring used a window longer than CAP / R. scripts/engine/xe_nonce_cap.c simulates it: offered 1M tx/s at W = 2 with one transaction per million at 300 s accepts 7,944 tx/s (99.2% refused), and 200k at W = 10 with the same 1 ppm accepts 12,711 (Hand, N=1, 400M offered transactions in simulated time). 2D-nonce transactions do not touch the ring.

**Options** (per-operation cost: xe_nonce_cap.c, one core, prefetch 16, THP, seen table of 8-byte cells as xe_kern.tl at load ≤ 0.36; Hand, N=3, indicative only, not a bench-box number):

| option | entries | xe tables (seen cells + 32 B hash + 8 B expiry) | ns per transaction (delete + look up + insert) | consensus |
|---|---|---|---|---|
| (a) windows ≤ 6 s for 500k, ≤ 3 s for 1M (4 s and 2 s with margin): load.sh TXGEN_VALID_SECS | 3M | 178 MiB | 46.2-51.0 (2 s at 1M, 4 s at 500k, 10 s at 200k: 3.42 cells read) | none: the window is the client's choice; benchmark numbers then hold only for that workload |
| (b) a larger ring: 1M x 10 s x 1.5 = 15M | 15M | 1,084 MiB | 39.1-39.9 (2^26 cells, load 0.22 after rounding up to 2^k: 2.66 cells) | a hard fork in every client (TIP-1093 did 300k to 3M): CAP decides which transactions are valid and where ptr wraps, so both change state roots. Growing is migration-free (the new slots are empty); shrinking is not |
| (b) at 30M (1M x 20 s x 1.5) | 30M | 2,168 MiB | 40.4-40.8 | as above |
| (b) sized for the maximum window: 1M x 300 s | 300M | ~12 GB + 8 GiB (est.) | (not run: past the Hand's 14 GB) | as above, and it does not fit the 24G cap with state |
| (c) entries filed by expiry second (512 buckets), a bucket drained when the block time reaches it; refused only when CAP entries are live | 3M | 201 MiB | 32.4-35.1 (2.49 cells: the table holds only live hashes) | a new precompile layout and rule (a TIP and a hard fork). Sustains CAP / mean window and 1M at W = 2 with 1 ppm, 100 ppm and 1,000 ppm of 300 s windows (0 refused); its drains are one seen-slot clear per entry in the trie, as the ring's evictions are, so O(1) frees hold only for the node's own tables |

Per-operation cost does not limit any option: 50 ns at 1M tx/s is 5% of one core, and partitioned by hash it spreads over the lanes (10.5). Memory beyond xe's tables is the state's 2 slots per entry (ring[i] and seen[h]): ~107 B per entry on Rust's disk (TIP-1093), 2 x 128 B key-table entries plus their 64 B index in xe over disk3 (docs/engine/xe_state_iface.md), ~640 B in memory tries (STORAGE.md's ~320 B a leaf, est.): 15M entries would take ~6-10 GB of the 24G in memory (est.), so (b) past ~15M does not fit.

**Recommendation.** For the 200k, 500k and 1M milestones run txgen with W = 10, 4 and 2 s (load.sh TXGEN_VALID_SECS; 3 s at 1M if inclusion latency needs it, at no margin) and report the window with every number. Because the protocol sustains 10k tx/s whatever the mix, a production rate above that needs a protocol change, and (c) is the shape: a bigger ring (b) still stops at one 300 s window, and sized for 300 s at 1M it does not fit.

### 10.10 Static allocation: startup regions and pre-faulting

The block path should not map memory or take a first-touch page fault. node/hex.tl holds the one helper every validator build links:

- `nd_map(n, sh)`: n zeroed bytes, MAP_SHARED (sh 1) or MAP_PRIVATE (sh 0), MAP_NORESERVE, with the huge-page hint at 2 MiB or more; 0 when the mapping fails. nd_shm and nd_mmap_shared are its shared form.
- `nd_prefault(a, n, touch)`: madvise MADV_POPULATE_WRITE (Linux 5.14+) of the pages over [a, a + n), contents kept. With touch 1, a kernel that rejects the advice (EINVAL or ENOSYS) gets one rewrite of a byte per 4 KiB page instead; touch 0 never writes (for ranges other processes may be writing).
- `nd_region(n, sh)`: both, at startup, before the forks.

What a fork keeps (src-tl/tests/node_prefault.tl, 8 MiB regions, one hosted Linux 6.18 machine): a child reads a private region pre-faulted before the fork with 0 minor faults, since its page tables are copied. A shared region is not: the kernel copies no page tables of a shared mapping at fork, so the child takes faults on its first read (129 for 2,048 pages, with fault-around) unless it calls nd_prefault itself after the fork (then 0; the pages are already there, so this only maps them). So a shared ring or staging area needs the parent's pre-fault once and each forked reader's pre-fault after its fork, the pattern node/import.tl imp_px_fresh already follows per worker.

