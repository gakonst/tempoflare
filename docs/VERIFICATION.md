# Verification against Rust tempo (2026-11-30)

An independent check of the throughput and correctness claims in docs/REAL_STATE.md, with Rust tempo as the
reference: Rust re-executes the chains tempolang produced, the same pre-signed transactions go into every node, and the
throughput rows are re-measured on the same boxes, interleaved. Every number here is a bench-box or AWS measurement
with its commit, box and run count; nothing is estimated.

Reference: tempo-reth 1.19.0 (release, sha 697ea978) and tempoxyz/tempo main 930b7fa4 (1.19.2-dev). Bench boxes:
m4-metal-large (EPYC 9254) in FRA/FRA2, performance governor, loopback NOTRACK, clock gate (xe_box.sh gate) 4,057-4,060
MHz all-core on CPUs 0-7 before and after every set. Networked: tempoxyz/tempo-multi-region-benchmark, 4x c6id.8xlarge.

## Verdict

| claim (docs/REAL_STATE.md) | verdict | measured |
|---|---|---|
| tempolang chains are valid Rust tempo chains (xe, in-memory full, disk3) | **holds for tip20 and the single-box public-mix; not for zone deposits under the newer ZonePortal until #818** | Rust 1.19.0 accepted every block of every single-box chain replayed (section 1) and of 20 networked disk3 tip20 phases (~54M txs); Rust main accepted every chain it was given. Senders recovered by Rust. |
| xe 81.5k tx/s, in-memory 37.8k, Rust 21.7k (bloat1gf, tip20 150k offered, 60 s cold, 24G) | **holds as a tip20 hot-path microbenchmark only** | xe 80,323, full 37,010, Rust 21,122 (N=3, main 422257c8); chains Rust-verified |
| ~110k / ~113.7k xe with the admission process (386fc444+4619a824) | **holds at 112.1k (load.sh)**; 113.7k is the busy-window figure | 116,265 / 112,148 / 112,147 by load.sh; busy window 115,975-120,261 (+3.4%) |
| 105,257 at 519fa95a | holds (N=1) | 106,217, Rust all_ok |
| X-M4 104.6k at 29a20b37 (5.03x Rust) | **same scope as above** | not rerun at 29a20b37; the trees around it (386fc444+4619a824, 09a57550+4619a824) measure 108-112k and replay all_ok |
| xe handles realistic traffic | **does not hold** | xe never proposes a tx over 512 raw bytes (XAD_RAWC) but still answers its hash: public-mix stalls at its funding step (0 txs, 444 empty blocks) |
| xe in memory runs "real state" | **does not hold** | OOM-killed (exit 137) in the warm phase of 9 of 9 bloat1gf runs at 24G; cannot start on bloat10gf at 24G or 96G |
| disk3 vs Rust on tip20, bloat10gf, single box | **holds**: 2.2x | disk3 46,441 vs Rust 20,709 cold (N=3, 24G); warm 48.0k vs 20.2k |
| disk3 vs Rust on the cold-heavy load (bloat10gf) | **Rust leads** | 24G/8 CPUs cold: Rust 13,446 vs disk3 8,339; reference budget (16 CPUs, 60G): Rust 20,515 / 20,078 vs disk3 8,383 / 11,590 (cold / warm) |
| disk3 1.13x Rust on public-mix (bench box, matched 6k offer) | **does not hold as capacity** | at TPS=40000 (one pipeline's ceiling ~29.6k): bloat1gf Rust 11,723 vs disk3 10,686 (24G), Rust 16,083 vs disk3 11,038 (reference budget); bloat10gf Rust 10,980 vs disk3 5,354 (2.05x Rust) |
| networked N3b: disk3 ~28.9k vs Rust ~13.4k (2.15x) | **reproduces on that harness; 1.69x against a tuned Rust arm** | old harness: 29,228 vs 13,282 (2.20x); tuned Rust arm: 28,949 vs 17,080 (1.69x); disk3 is load-generator-bound in both |
| networked public-mix | **Rust leads** | matched 6k offer: disk3 2,676 vs Rust 5,963 tx/s (0.45x); flood: 2,737 vs 5,278 (0.52x, 0.37x gas). Rust rejected all 6 disk3 public-mix phases (2,500 gas too much per first zone deposit: a missing account warm in the storage-credit hook, fixed in #818) |
| CPU per transaction (lifetime cgroup CPU / (tps x 60)) | **overstates** | on the same run: 109.7 us/tx by the old formula vs 75.7 over the counted window (+45%) |

## 1. Rust re-execution

**Tool.** scripts/verify/rust_replay.sh (with rr_blocks.py): imports a run's block store (load.sh's LOAD_STORE) or an
RPC export (scripts/engine/xe_chain.sh) into tempo-reth from the same dump and genesis, one import pipeline per block
(`RR_CHUNK=0`) with --fail-on-invalid-block, or 8 blocks a pipeline (`RR_CHUNK=8`: header, tx root, senders,
execution, gas used, receipts root and logs bloom every block; state root every 8th block and at the tip; any state
divergence persists to the next check). It then compares Rust's tip hash with the chain's. Since #808 it is xe_box.sh
verify's default verifier.

Controls: a tampered state root and a tampered receipts root at block 20 are refused at block 20; a Rust-produced
chain replays all_ok.

**Block 0.** The in-memory and xe datadir (v0) builds block 0's header over the init alloc plus the synced
ValidatorConfigV2 account (header state root 0x7afc5fbe, hash 0x6bdace00...); Rust's regenesis onto the same
genesis.json writes 0x29c39c63 (hash 0x93e22e3c...), as disk3 (v2) does. The state underneath is the same (0xb019bf29;
block 1's roots agree), but a Rust node regenesised the way load.sh does cannot follow a v0 chain: its block 1 has
another parent. rust_replay.sh retries on the merged genesis (`block0=merged`). disk3 chains link to Rust's own
genesis, so their replay is fully independent of tempolang's importers. This is the disagreement between the two
tempolang importers' genesis roots: v0 is the one that differs from Rust.

**Chains replayed** (single box, bloat1gf unless noted; every one all_ok in Rust 1.19.0):

| chains | tree | blocks / txs | Rust main |
|---|---|---|---|
| xe, claimed env (a-xe-main; b1g-r1/r2/r3-xe) | 09a57550, 422257c8 | 279-342 blocks, 4.8-8.5M txs each | a-xe-main all_ok |
| xe + admission process (b-xe-adm; b1g-r1/r2/r3-xebr) | 09a57550+4619a824, 386fc444+4619a824 | 329-362 blocks, 6.9-8.7M txs each | b all_ok |
| c-xe-adm386 (the 068a535e row's tree) | 386fc444+4619a824 | 357 / 6,712,636 | all_ok |
| f-xe-519 | 519fa95a | 351 / 6,580,113 | all_ok |
| in-memory full (d-full-main; b1g-r1/r2/r3-full) | 09a57550, 422257c8 | 229-285 blocks, 2.3-2.4M txs | d all_ok |
| disk3 (e-disk3; b1g-r1/r2/r3-disk3) | 09a57550, 422257c8 | 299-524 blocks, 3.1-6.3M txs | e all_ok |
| disk3 bloat10gf (b10g-r1-disk3; c10g-r1-disk3_24G cold-heavy) | 422257c8 | 525 / 5,987,243; 423 / 1,168,935 | |
| fixed workloads (w2m, e2m; xe 688a339e, full 688a339e, disk3) | | 264-678 blocks, 1.08-2.0M txs | |
| adversarial runs (xe688-adv, xe688-adv2, xefix-adv, full688-adv, fullfix-adv, disk3-adv) | 688a339e, fixes | 122-133 blocks, ~50k txs | all_ok |
| public-mix, bloat1gf: full, disk3 (both budgets), xe (empty) | e0265fd8 | 191-878 blocks | |
| public-mix, bloat10gf: disk3 x3 | e0265fd8 | 311-313 blocks | |

**RPC vs chain.** The blocks load_sum.py counted for tps (blocks-cold.jsonl, from RPC) match the replayed store in tx
count and gas at every height on the six chains checked (a, b, c, d, e, f: 199-276 blocks each).

## 2. Identical workload and adversarial transactions

scripts/verify/workload.sh (with workload.py, replay-txgen): txgen ca43732 signs a fixed file once; load.sh streams
shard i of the file to pipeline i instead of generating. Files: w2m (2,000,000 tip20 transfers, protocol nonces,
seed 11, sha256 a545be0d...), e2m (2,000,000 expiring-nonce tip20, the claimed runs' preset, seed 23, sha256
28cbf7dc..., signed just before use), w50k/e50k, and public-mix pm50k/pm1m (scripts/verify/workload.sh, #781).

At 15k offered, Rust 1.19.0, xe (688a339e, claimed env), the in-memory node (688a339e) and disk3 included **the same
2,000,000 txs** of w2m and of e2m: no missing or extra hash, no per-tx status or gas difference (w2m gas
80,639,733,004; e2m 104,637,413,720), and the same nonces and four token balances on all 8,001 touched accounts, fee
recipient included. Public-mix: Rust and the full node include the same 56,103 (pm50k) and 1,006,103 (pm1m) txs.

**Signatures.** No admission or import path takes a sender without recovering it from the signature (or from a hint
keyed by the full tx hash of a local recovery). Bit-flipped r and s, high-s, v=29, a 64-byte signature, a transplanted
signature, a wrong chain id and chain id 0 are refused as Rust refuses them. Rust independently recovered every sender
of every replayed chain.

**Adversarial cases** (40+: bad nonce gap and replay, overspend of the fee token and of a TIP-20 balance, gas limit
over the block's, priority over max fee, expired and future validity windows, duplicates, other TIP-20 tokens and fee
tokens, transferWithMemo, 2D nonce keys, sponsored txs, two calls, call value): xe, full and disk3 give Rust's outcome,
receipt status and gas, except:

- max fee below the 0.6 gwei base fee floor was pooled (a hash returned, never included) where Rust refuses it: fixed
  in #774;
- the importer accepted a block whose tx gas limit exceeds the block's remaining gas (Rust:
  TransactionGasLimitMoreThanAvailableBlockGas): reproduced on 66 vector blocks, fixed in #786;
- the importer accepted a non-empty withdrawals list with a matching root (Rust refuses any withdrawals): fixed in
  #782, which also refuses a block whose tx root cannot be computed (#773 is the same change alone);
- the storage-credit hook did not warm the 0x1060 account (section 4): fixed in #818.

## 3. Single-box throughput

Method: stage100 load (load.sh), `--max-pending 0`, node CPUS=0-7 and MEM_CAP=24G unless noted, txgen on the same
box (TXGEN_CPUS=8-23,32-47, 4 pipes), cold then warm phase, 60 s each, N=3 interleaved with the arm order rotated
every round, medians. tps is load_sum.py's (the harness window); "busy" is blocks with 1,000+ txs. CPU per tx is
cgroup CPU over load_sum's window divided by its counted txs. tempolang arms run with TL_RPC_HOLD=110000
TL_POOL_PENDING=120000; Rust with bench-e2e.nu's 200k pool caps.

**tip20 as claimed** (bloat1gf, 150k offered, main 422257c8; xebr = 386fc444+4619a824):

| arm | cold tx/s (3 runs) | median | busy | offered | CPU us/tx | block p50 / p99 ms | warm phase | Rust replay |
|---|---|---|---|---|---|---|---|---|
| Rust 1.19.0 | 20,947 / 21,676 / 21,122 | **21,122** | 21.6-22.3k | | 327-338 | 290 / 474 | 20,475-21,081 | (reference) |
| in-memory full | 36,839 / 37,236 / 37,010 | **37,010** | 38.1-38.5k | | 83-84 | 310-320 / 428 | OOM 3/3 | all_ok 3/3 |
| xe | 80,085 / 80,601 / 80,323 | **80,323** | 82.8-83.3k | 83.0-83.7k | 48.9-49.6 | 341 / 415-426 | OOM 3/3 | all_ok 3/3 |
| xe + admission process | 116,265 / 112,148 / 112,147 | **112,148** | 116.0-120.3k | 147.8-148.5k | 50.5-52.1 | 232 / 417-428 | OOM 3/3 | all_ok 3/3 |
| disk3 | 49,911 / 48,548 / 49,162 | **49,162** | | | 73.7-74.0 | 293-300 / 428-432 | 49,787-50,353 | all_ok 3/3 |

99.9% of xe's transactions took its hot path (x3_hot) here. xe main's offer was 83k, not 150k: txgen on the same box
is the limit for that arm. Peak cgroup memory: Rust 17.8-18.0 GB; the in-memory arms reach the 24G cap.

**Same transfers, one fixed file** (w2m: 2M protocol-nonce tip20 txs, 8,000 senders, 150k offered, 120 s, N=1):
Rust 34,905 (all 2M), full 28,650 (1.42M included), xe 36,925 (all 2M, **0% hot path**: x3_why=63, ~2.1 cores busy,
offer-bound), xebr 24,729 (1.08M), disk3 49,092 (all 2M). With the claimed expiring-nonce file signed at send (e2m),
xe includes all 2M at 42,715 (the signer caps the offer at ~43k) and Rust 1,930,934 at 17,426 (69,066 expired).
xe's lead depends on its one hot shape: a 0x76 tx, one TIP-20 transfer or transferWithMemo, nonce key 2^256-1,
pathUSD fees, no fee payer, valid_after 0.

**bloat10gf**, tip20 150k offered, 24G (N=3): disk3 46,441 cold / 48.0k warm vs Rust 20,709 / 20.2k (2.2x), disk3 at
76 us/tx and 3.5 cores; full, xe and xebr are OOM-killed at startup at 24G and at 96G (peak 103 GB).

**bloat10gf cold-heavy** (WORKLOAD=cold, 50k offered, LOAD_ACCOUNTS=1250, txgen on 8-15,32-39, N=3):

| budget | Rust cold / warm | disk3 cold / warm |
|---|---|---|
| CPUS 0-7, 24G | 13,446 / 7,999 | 8,339 / 11,271 |
| CPUS 0-7,16-23, 60G (bench-e2e.nu's) | 20,515 / 20,078 | 8,383 / 11,590 |

disk3 stays at ~2.4 busy cores and ~285 us/tx; Rust uses 11.2 cores at the reference budget.

**public-mix** (main e0265fd8, PRESET=public-mix through load.sh's preparation, one txgen pipeline, TPS=40000 =
the pipeline's ceiling ~29.6k offered, cold 60 s, N=3; load_sum's window includes ~3.6k funding txs):

| dataset, budget | Rust 1.19.0 | disk3 | in-memory full | xe |
|---|---|---|---|---|
| bloat1gf, 24G | **11,723** (busy 14,695; 471 us/tx) | 10,686 (13,471; 231 us/tx; includes all it accepts) | OOM-killed 3/3 | 0 txs (512-byte cap) |
| bloat1gf, reference 16 CPUs / 60G | **16,083** (20,240; 593 us/tx) | 11,038 (14,004; 227 us/tx) | 12,866 (16,258; 56-61% of sent included; 32.7 GB) | |
| bloat10gf, 24G | **10,980** (13,702; 504 us/tx) | 5,354 (6,666; 345 us/tx) | | |

disk3 is intake-bound on public-mix: it includes everything its RPC accepts but accepts 14-16.5k/s where Rust accepts
17.6-27.6k/s. Every tempolang public-mix chain here replays all_ok in Rust 1.19.0.

## 4. Networked (AWS)

4 validators c6id.8xlarge, bloat 10 GiB (state-bloat sha256 50235d99, tempo-xtask a86fa1e), 1,000 accounts, T13,
`--max-pending 0`, 16 signing workers, 80k offered, 4,000 concurrent requests, 90 s phases, 2 phases a run, 3
successful runs per arm alternated. tempolang:disk3 at b803e214 (xe proposes only on a lone validator: these rows are
disk3). Every run now exports its chain (all four validators' heights, hashes and roots, raw blocks from validator 0,
genesis and dataset identity); all four validators agree at every height of every phase.

| set | disk3 included tx/s | Rust included tx/s | ratio |
|---|---|---|---|
| tip20, N3b's harness (tempolang-bench-test, us-east-1) | 29,228 [27,397-29,929] | 13,282 [13,244-13,350] | 2.20x |
| tip20, tuned Rust arm (maxperf x86-64-v3, 200k pools, deferred consensus verification, shared execution cache; us-west-2) | 28,949 [27,494-29,802] | 17,080 [16,959-17,233] | **1.69x** |
| public-mix, matched 6k offer | 2,676 (inclusion p50 17.4 s, RPC p99 6.9 s) | 5,963 (inclusion p50 20 ms) | 0.45x |
| public-mix, 80k offered | 2,737 (406 Mgas/s) | 5,278 (1,100 Mgas/s) | 0.52x (0.37x gas) |

- disk3 accepted every tip20 send in every phase; one load generator makes ~29-33k sends/s, and more concurrency
  lowered its sends to disk3 (24.9k/s, all included). disk3's networked tip20 cap is above what one generator offers
  and is not measured.
- N3b's Rust arm refused 52-57% of sends ("txpool is full"): its harness predates the benchmark repository's Rust
  tuning. Against the tuned arm the ratio is 1.69x.
- Rust 1.19.0 re-executed all 20 exported disk3 tip20 phases (smoke, r1-r3, t1-t2, w1-w3; 632-758 blocks and 2.6-2.9M
  txs each): all_ok, tip hashes equal, genesis equal to tempolang's block 0. Before this, disk3's networked roots
  were only checked by disk3 validators against each other.
- **Rust rejects every disk3 public-mix phase** (pmw1-3, 6 of 6) at its first workload block: block gas used is
  2,500 higher per zone deposit that is the first into its portal (pmw1 baseline-1 block 150: 65 such txs, +162,500).
  Cause: tempolang's TIP-1060 storage-credit hook on a zero-crossing SSTORE (src-tl/exec/tempo.tl tp_sstore_credits)
  reads the owner's credit slot at 0x1060 without warming the 0x1060 account, as Rust does (tempo
  crates/evm/src/instructions.rs load_account and crates/precompiles/src/storage/evm.rs sload_journal, from
  storage_credits/accounting.rs), so the portal's later CALL to 0x1060 in the same tx pays 2,600 cold instead of 100
  warm. The benchmark's genesis carries a newer ZonePortal (0x5AD1, 28,248 bytes) that calls 0x1060 on a portal's first
  deposit; the single-box genesis's portal (24,315 bytes) does not, which is why single-box public-mix chains replay
  all_ok. Shared by disk3, the in-memory node and xe (exec/tempo.tl). Fixed in #818 (vectors 214-217 in
  src-tl/exec/drivers/tempotest.tl); on one box with that portal, disk3 before the fix fails Rust's replay at block 72
  (+12,500, 5 first deposits) and with it replays 319/319 all_ok. The networked public-mix rates above are from the
  unfixed binary.

Runs: tempoxyz/tempo-multi-region-benchmark actions runs r1-r3 disk3 46357912109, 46362520811, 46364588927; Rust
46358719993, 46360690081, 46364816854; tuned w1-w3 disk3 46377726253, 46380297838, 46382743457; Rust 46377848609,
46380150207, 46382887207; public-mix pmw1-3 disk3 46377968109, 46385449021, 46385587316; Rust 46380440410,
46383030934, 46385728845; matched pm6k disk3 46388319804, Rust 46388466286; raised load disk3 46390804422, Rust
46388617684.

## 5. Harness corrections

- CPU per transaction: the old metric divided lifetime cgroup CPU (startup and drain included) by tps x 60; over the
  counted window it is 45% lower on the same run (75.7 vs 109.7 us/tx). load.sh now samples cpu.stat during the phase
  (load_<phase>.cpu_us_tx; the old figure is cpu_ms_life). #777.
- Busy-window ("P lines") tx/s runs 3.4-3.5% above load_sum's: quote load_sum's.
- The verifier is packed with FULL_R3=0 per commit, runs under env -i with TL_FULL_R3=0, and import_ok rows carry its
  commit and sha256; verify ties every replayed block to the RPC chain and load_sum's rows (LOAD_CHAIN). #776.
- xe_box.sh run-rust runs Rust from the same script and env; REF_BUDGET=1 gives bench-e2e.nu's 0-7,16-23 / 60G budget;
  a reused TAG is refused; txgen pipes and workers are sized from the box's CPUs. #778.
- scripts/netbench/aws.sh follows the run its own dispatch created and takes RUST_ARGS for the Rust arm. #801.

## Reproduce

Box (m4-metal-large, FRA): scripts/verify/bench/README.md lays out the box; then

    sudo bash pm_setup.sh bloat1gf 1024 && sudo bash tl/scripts/engine/xe_box.sh gate
    # tip20 as claimed, N=3 rotating: Rust, full, xe, xe + admission process, disk3
    sudo DS=bloat1gf bash rounds.sh b1g 3 reth full xe xebr disk3
    # fixed workload (checkout with scripts/verify/workload.sh)
    bash tl/scripts/verify/workload.sh gen /data/storage/wl/w2m 2000000 11
    sudo DS=bloat1gf bash roundsw.sh w1g 1 reth full xe xebr disk3
    bash tl/scripts/verify/workload.sh compare /data/storage/wl/w2m reth-w2m xe-w2m full-w2m disk3-w2m
    # cold-heavy, both budgets
    sudo env DS=bloat10gf WORKLOAD=cold LOAD_ACCOUNTS=1250 TPS=50000 TXGEN_CPUS=8-15,32-39 bash rounds.sh c10g 3 reth:24G disk3:24G reth:60G:ref disk3:60G:ref
    # public-mix
    export PRESET=public-mix PHASES=cold TXGEN_PIPES=1 TPS=40000 DURATION=60 TXGEN_CPUS=8-15,32-39
    bash pm_runs.sh pm1 3 reth:24G full:24G disk3:24G; bash pm_runs.sh pmr 3 reth:60G:ref full:60G:ref disk3:60G:ref
    # Rust re-execution of a kept block store
    sudo -E env RETH=$SD/bin/tempo-reth RR_CHUNK=8 bash tl/scripts/verify/rust_replay.sh run $SD/results/<tag>.store $SD/bloat1gf/node-devnet/genesis.json $SD/rr/<tag>
    python3 -I vf_sum.py <tag>; python3 -I xp_sum.py <node log>

Networked: `GO=1 TL_REF=<sha> TPS=80000 MCR=4000 SEND_ARGS='--max-pending 0 --signing-workers 16' sh scripts/netbench/aws.sh`
(N3b's harness), with `BR=verify/aws-tuned REGIONS=us-west-2 RUST_ARGS='--consensus.verification-mode deferred
--engine.share-execution-cache-with-payload-builder'` for the tuned Rust arm and `PRESET=public-mix` (TPS=6000 for the
matched offer).
