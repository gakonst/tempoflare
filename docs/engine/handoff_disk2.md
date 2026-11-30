# Handoff from the disk2 swarm lead (Nov 23-25)

Numbers on dev-georgios (Zen 5 5.1 GHz) do not count; bench boxes run disk2 ~0.70-0.75x of it.

- main disk2 ~8.2-9.7k cold / 8.1-9.5k warm vs Rust ~28-31k (dev-georgios). Bench box: ~7,220 vs 23,954.
- Import 101 s vs Rust 529 s; datadir 6.91 GB vs 27.7 GB (72373318). 100 GiB: import 1,225 s, 64.1 GB, 4,596/4,580 tx/s in MEM_CAP=24G (173c2d18); Rust 100 GiB never finished.

Landed primitives (main): datadir v2 store + disk2 node path (M1); WAL with fdatasync on a syncer, delta layers, forked merger, one root per block (M2, 9066a0d5); shared-memory delta layers + reader pins (109811c7); forked readers (7eb4673d); TL_SPLITVAL default (+26% cold); galloping union merge (d5a93381); index-only reader reloads (09ebed8a); readers merge only appended layers (da262cc8); root workers default 8 + root-ahead + bucket groups (3c591329, 4eca9e9f); radix sort of staged writes (5fcbcccf); page decode by words (7b6f8c80); hashed-key staging (a6197a6a, root_us -27%); record-cache budget/eviction (98f29132); 512 MiB-capped memory for 100 GiB (173c2d18); io_uring batched reads (ff43c289, unwired); 32 front workers; 400 ms cadence (7cfdd032); build bench scripts/storage/buildbench.sh (a8d34062, f47e0718, aa9ca793). Correctness: restart meta-page fix dcaaef31, union-after-pops root fix 372bd4e5, WAL mend 25deba2e (residual 0b4faae4, DISK_NODE s5), rotating v2_dst seeds a5cd8e0f, scorecard disk/disk2 seams 91388e78.

Where time goes (REAL_STATE 'Build bench to load'): build bench 11.4 us/tx with protocol nonces vs ~77 under load; expiring nonces add ~55 us/tx (ring/seen slot reads ~34 CPU, root-ahead on thread ~17, root ~8.6, seal ~5.7). Validator thread is the cap and scales with single-core clock (be0a47b6). Rust's serial chain ~10 us/tx; everything else on other threads.

In flight: resident expiring-nonce ring + seen set (wip/v2core-nring-land 042d3272): bench B main thread 99.6->75.1 us/tx. Unlanded: selection seen[new-hash] via resident set (wip/nring-seen 7f27b900).

Failed/parked:
- Sealer (root+keep in separate process; wip/seal-ahead 4b65cbb9): exec 61->33 us/tx with root-ahead off thread, but node waits ~99 ms/block for sealer vs 32 ms own root (sealer root 30-73 ms, +8-10 restage, +9 import of ~1.7 MB). To win, sealer root must be ~12-15 ms. What would work: a pipeline that doesn't wait for N's root while N+1 executes (needs consensus/propose changes; v2_keep_defer/attach on wip/seal2-defer b980a989, passes v2_dst mode w).
- Parallel exec over forked readers (wip/disk2-par): correct, store reads 14.7->6.2% of thread, but contends for 8 CPUs; only pays once root-ahead is off the thread.
- Root-ahead in root workers (d8630e8c) halved throughput; reverted. Planner process (ccdfa3db) root wait ~23 ms/block; reverted.
- Nonce read-ahead readers stole CPU; owner page cache 512 MiB lost; mmap neutral; owner-wide resident nonce table 4.19M slots too big.
- 300 ms cadence, speculative builds, TL_WBTX, classification from admission, receipts root cuts: no win.
- Hazards: perf -g halves disk2's rate (profile by /proc sampling); dev-georgios shared.

AWS networked run: scripts/netbench/aws.sh on main (~$40-60).
