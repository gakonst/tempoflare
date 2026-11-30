# The networked gap: disk3 vs Rust tempo on AWS

W2, 2026-11-28. Question (lead, top priority): on the AWS 4-validator matrix
(docs/REAL_STATE.md, "Networked: AWS 4 validators") disk3 at 5a44c733
included 12,881 tx/s against Rust 1.19.0's 14,284, though one disk3 node
on a bench box is 27% ahead. What caps each, and why is disk3 behind?
Reproduce every number below with
`python3 scripts/netbench/breakdown.py <gh run download dir>`.

## Answer

1. **The shared cap is txgen's closed loop, not the offered rate or the RPC.**
   The workflow runs txgen with `--max-pending 50000`: the sender reserves
   a slot per send and frees it only when it sees the transaction in a block
   (tempoxyz/txgen crates/bench-core/src/sender.rs). Its sends per second
   equal the block transaction counts exactly. So
   **tx/s = 50,000 / (send -> observed inclusion)**: 3.95 s for disk3 and
   3.78 s for Rust in r2. The 50k offered and the RPC's latency (1.2 vs 0.8
   ms p50) do not set the result; inclusion latency does.
2. **Rust is block-capacity bound.** Its builder stops at a time budget:
   257 ms per block for 6,878 transactions (37 us/tx); newPayload verifies at
   22 us/tx on every validator; a block every 531 ms. Every pool holds every
   transaction (it gossips all), so inclusion is a FIFO queue: p50/p99
   3.0/3.6 s.
3. **disk3 was bound by transactions only one validator held.** Past
   TL_GOSSIP_DEEP (binary default 16,384 pending) a validator stops
   gossiping its own clients' transactions (node/val_rpc.tl vr_backlog), a
   rule made for four validators sharing one box. On AWS it skipped 53% of
   all transactions (596k of 1.12M; one validator gossiped 10% of its own).
   Each leader built mostly from its own pool: 92 of 134 blocks came in
   under the selection cap (8.3k vs a cap of 11.8k), and a pinned
   transaction waited for its validator to lead again: inclusion p50/p90/p99
   2.0/6.1/9.7 s. That tail filled txgen's window. Verifiers also had to
   recover senders for the transactions they never received: verify 27-29
   us/tx against the build's 22.
4. **Always gossiping (TL_GOSSIP_DEEP=0) puts disk3 ahead of Rust: 15,782
   and 15,428 tx/s vs 12,904 and 13,071 on the same hosts, in both phase
   orders (+22%, +18%; mean of the two +20%)**, and above every Rust phase
   of the matrix (12,987-14,387). It is now the harness default
   (scripts/harness/tempo; a single node has no peers, so bench-box loads
   are unchanged).

## Runs

| Run | Phase | Build | tx/s | Inclusion p50/p90/p99 (s) | tx/block | Interval p50 | Under cap | Not gossiped |
|---|---|---|---|---|---|---|---|---|
| r2 46116713033 | baseline-1 | disk3 5a44c733 | 12,652 | 2.0/6.1/9.7 | 8,347 | 634 ms | 92/134 | 53% |
| r2 46116713033 | feature-1 | disk3 5a44c733 | 12,535 | 1.8/6.8/11.7 | 7,929 | 618 ms | 101/141 | 51% |
| r2 46115136508 | baseline-1 | Rust 1.19.0 | 13,234 | 3.0/3.4/3.6 | 6,886 | 532 ms | - | 0 |
| r2 46115136508 | feature-1 | Rust 1.19.0 | 12,987 | 3.2/3.4/3.7 | 6,621 | 539 ms | - | 0 |
| A/B 46123986949 | baseline-1 | **B: + TL_GOSSIP_DEEP=0** | **15,782** | 1.9/2.5/3.0 | 11,964 | 785 ms | 31/117 | 0% |
| A/B 46123986949 | feature-1 | A: main e025801f | 12,904 | 1.9/6.1/10.7 | 8,255 | 603 ms | 108/138 | 54% |
| A/B 46123955563 | baseline-1 | A: main e025801f | 13,071 | 1.9/6.2/11.1 | 8,159 | 634 ms | 107/142 | 54% |
| A/B 46123955563 | feature-1 | **B: + TL_GOSSIP_DEEP=0** | **15,428** | 1.9/2.6/3.4 | 11,298 | 775 ms | 29/122 | 0% |

A and B are main e025801f with TL_VXLOG=1 (the "node: vx" verify lines);
B adds TL_GOSSIP_DEEP=0 (branches wip/w2-nb-a, wip/w2-nb-b). Same setup as
the matrix: 4 x c6id.8xlarge in us-east-1, bloat 10 GiB, txgen tip20 at
50,000 offered for 90 s, 1,000 senders, max-concurrent-requests 2,000, T13.
Each run's two phases share the hosts; the second run swaps the order.

## Per block

Block interval against the previous block's size (interval[n] = a + b x
txs[n-1], r about 0.9):

| | a (ms) | b (us/tx) | Build | Next leader: arrival -> its build | Verify (vx) | Arrival -> verdict |
|---|---|---|---|---|---|---|
| Rust (r2) | 266 | 38.4 | 257 ms, 37 us/tx | - | 22 us/tx | - |
| disk3 r2 | 180 | 58.1 | 223 ms (select 29, execute 155, merge 24, roots 17, seal 27) | 404 ms = 144 + 32 us/tx | - | - |
| disk3 A | 203 | 53.7 | 219 ms | 394 ms | 225 ms, 27.2 us/tx | 394 ms |
| disk3 B | 284 | 40.2 | 310 ms (select 50, execute 205) | 417 ms = 123 + 24 us/tx | 227 ms, 18.9 us/tx | 408 ms |
| disk3 A (run 2) | 179 | 56.0 | 214 ms | 389 ms = 139 + 31 us/tx | 219 ms, 26.9 us/tx | 387 ms |
| disk3 B (run 2) | 311 | 37.1 | 293 ms (select 47, execute 194) | 399 ms = 159 + 21 us/tx | 210 ms, 18.6 us/tx | 389 ms |

- disk3's fixed cost per block is lower than Rust's; its cost per
  transaction was higher, mostly on the peers. Always gossiping cut it from
  54-58 to 37-40 us/tx, Rust's 37-38.
- Of the next leader's ~410 ms from a block's arrival to its own build,
  ~10 ms is votes: it builds about 9 ms after its verdict. The verdict comes
  ~400 ms after arrival while the block's execution (vx us) is ~226 ms, so
  ~180 ms per block is spent before or around verification on the peer's
  main loop. That share and verify-before-vote ordering are W3's next work, with
  forwarding transactions to the next leader instead of gossiping to all.
- With every pool full, blocks reach the selection cap (about 12k, the 300 ms
  build budget VG_BUILD_MS) in 86 of 117 and 93 of 122 blocks: disk3 is now
  capacity-bound like Rust. The interval model's asymptote is 24.9-26.9k tx/s.
- Selection now drops many transactions already included by another
  leader (the "expired" counter, mostly pr_seen replays: 250-395k per
  validator per phase); select grew from 28-29 to 47-50 ms per block. Dropping a
  block's transactions from every pool at commit would take that off the
  critical path.

## Uncapped matrix (always-gossip on main)

3 rounds, alternating which goes first, 2 phases each: disk3 at main
f44592f5 (always-gossip, e28baa34) against Rust 1.19.0, the matrix setup
with `--max-pending 0` on both arms (bench-args, verified in each phase's
bench-args.json), so txgen's window caps neither. Uncapped, txgen's own
tx/s is its send rate (26-34k/s, with 0.6-1.8M sends refused per phase);
the rows below count what the blocks included (run_stats.avg_tps).
Runs: disk3 [46132013511](https://github.com/tempoxyz/tempo-multi-region-benchmark/actions/runs/46132013511),
[46133533527](https://github.com/tempoxyz/tempo-multi-region-benchmark/actions/runs/46133533527),
[46134788742](https://github.com/tempoxyz/tempo-multi-region-benchmark/actions/runs/46134788742);
Rust [46132044886](https://github.com/tempoxyz/tempo-multi-region-benchmark/actions/runs/46132044886),
[46133502899](https://github.com/tempoxyz/tempo-multi-region-benchmark/actions/runs/46133502899),
[46134818589](https://github.com/tempoxyz/tempo-multi-region-benchmark/actions/runs/46134818589).

| Median [min-max], 6 phases | Rust 1.19.0 | disk3 f44592f5 |
|---|---|---|
| Included tx/s | 13,357 [12,988-13,561] | **13,804 [13,420-13,983]** (1.03x) |
| Sends accepted (90 s) | 1.26M | 1.71M |
| Blocks / tx per block | 166 / 7,264 | 102 / 12,124 |
| Interval p50 | 541 ms | 909 ms |
| Interval model | 247-332 ms + 29-41 us/tx | 196-285 ms + 50-55 us/tx |
| Inclusion p50 / p99 | 4.7 / 10.0 s | 8.8 / 19.0 s |
| RPC p50 / p99 | 0.67 / 99 ms | 1.73 / 102 ms |
| Build | 256-260 ms, 35-37 us/tx | 304-310 ms (execute ~207) |
| Peers | newPayload 155-160 ms, 22 us/tx | arrival -> next build (pa) 511-528 ms = 40-71 ms + 37-39 us/tx |

- Uncapped, both networks include ~13.5k tx/s: disk3 1.03x Rust. Neither
  is capped by txgen any more; both by their block pipeline.
- disk3 builds 1.7x bigger blocks but makes 0.6x as many: its interval is
  ~870 ms against Rust's ~541. The next leader's wait from a block's
  arrival to its own build grew from ~400 ms under the 50k window to
  ~515 ms here (37-39 us/tx), while the proposer's build stayed ~306 ms.
  Each validator now admits ~1.7M sends per phase plus every peer's
  gossiped copy on the same thread that verifies, so intake competes with
  verify. That path (W3: batched sender recovery, verify
  ahead of intake) is disk3's networked cap now; the interval model's
  asymptote is 18.8-20.2k tx/s.
- disk3's inclusion latency is twice Rust's because it accepts 36% more
  sends into a deeper pool (TL_POOL_PENDING 120,000), not because blocks
  are slower to include them: the same rate drains a longer queue.

## The RPC hold on a network

The loop accounting (sx_validator.tl's stat line, "loop ms"; run
46137105463, uncapped, all 4 validators, both phases) puts intake at ~4.3% of
the validator thread: votes' handling (which runs verify, build and finalize)
55.1%, waiting for a message 32.2%, blocks' handling 7.6%, node_intake 2.5%,
node_idle (pump, gossip out) 0.8%, channel 6 gossip 1.0%. What intake did
cost was verify's speed: uncapped, each validator accepted ~1.7M sends a
phase and included ~1.24M, so the consensus process's mempool ring (MP_N
131,072 positions, holes included) filled: validator 1 dropped 167,606 and
refused 187,193 in a phase (0 and 0 under the 50k window), senders served
from the mempool fell from 2.44M to 0.62M, and peers' blocks verified at
28.8 us/tx instead of 18.7.

The harness now holds the RPC earlier when the node has peers
(--trusted-peers): TL_RPC_HOLD 64,000 and TL_POOL_PENDING 72,000 instead of
110,000 and 120,000 (single-node loads keep those). A/B, uncapped, both
phase orders, main 9eb42f08 + loop accounting + vxlog vs the same with the
hold:

| Run / phase | Arm | Included tx/s | Accepted | Inclusion p50 | RPC p99 | Verify us/tx | Interval p50 | Pool full / refused (v1) |
|---|---|---|---|---|---|---|---|---|
| 46138760593 ph1 | main | 13,688 | 1.70M | 9.3 s | 103 ms | 27.9 | 906 ms | 162,722 / 282,035 |
| 46138760593 ph2 | **hold** | **14,702** | 1.38M | 4.2 s | 2,117 ms | 22.3 | 810 ms | 0 / 0 |
| 46138792431 ph1 | **hold** | **14,179** | 1.31M | 4.3 s | 1,989 ms | 23.0 | 816 ms | 161 / 1,602 |
| 46138792431 ph2 | main | 12,997 | 1.70M | 8.6 s | 100 ms | 29.0 | 923 ms | 173,437 / 211,716 |

+7.4% and +9.1%: the hold arm's median 14,441 is 1.08x the uncapped matrix's
Rust (13,357). Sends now wait at the hold instead of being refused, so the
RPC's p99 rises to ~2 s, as a pool at its cap does in Rust (which refuses).

## N2 matrix (2026-11-29)

disk3 at main 8b92e4ee (with the RPC hold, the verify-path fixes, the
lone-node gossip fix, seen-once, pool compaction 6d7f64ea, the frame copy
a91e72f5 and the new compiler seed) against Rust 1.19.0, 3 rounds
alternating, uncapped (--max-pending 0), the matrix setup. Runs: disk3
46208516795, 46210676046, 46213424816; Rust 46208547562, 46210645223,
46213453699 (tempoxyz/tempo-multi-region-benchmark).

| Median [min-max], 6 phases | Rust 1.19.0 | disk3 8b92e4ee |
|---|---|---|
| Included tx/s | 13,320 [13,159-13,380] | **20,876 [20,692-21,439]** (1.57x) |
| Accepted sends/s | 13,930 | 21,579 (0 refused) |
| Inclusion p50 / p99 | 4.62 / 9.28 s | 2.64 / 6.40 s |
| Interval p50 / blocks per 90 s | 541.5 ms / 166 | 658 ms / 140.5 |
| tx per block | 7,200 | 13,406 |
| RPC p99 | 104 ms | 935 ms |

- disk3 rose 51% since the uncapped matrix (13,804); Rust is unchanged.
- disk3 includes nearly every send it accepts, and its RPC p99 near 1 s
  is the hold (64,000 pending) making sends wait: admission is the cap now.
  The hold counts the whole pending subpool, which includes transactions
  already selected into unfinalized blocks and every peer's gossiped copy;
  pool compaction (6d7f64ea) now keeps the consensus ring from filling, so
  a higher hold is the next A/B.

## The RPC hold, tuned (2026-11-29)

After N2, disk3 included almost every send it accepted (~21k/s) and its
RPC held at 64,000 pending. The hold counts the whole pending subpool:
transactions already selected into blocks not yet finalized and every
peer's gossiped copy as well as the ones waiting. AWS A/Bs on the matrix
setup, uncapped, both phase orders each (harness networked default
against a branch):

| Hold / pool cap | Included tx/s vs the default | Inclusion p50 / p99 | Interval p50 | Blocks under cap |
|---|---|---|---|---|
| 96,000 / 104,000 vs 64,000 | -12% (18,849 / 18,829 vs 21,435 / 20,992) | 8.2 / 18 s | 758-769 ms | ring full 12-74k a validator, 326-397k compactions |
| 48,000 / 56,000 vs 64,000 | +0.5% / +1.0% (21,323 / 21,347 vs 21,221 / 21,143) | 1.9 / 4.3 s (from 2.6 / 6.9-9.9) | 629-635 ms | 55-57 of 146-149 |
| 32,000 / 40,000 vs 48,000 | -1.5% / -0.2% (20,500 / 20,986 vs 20,808 / 21,021) | 1.2 / 3.7 s | 499-514 ms | 130-142 of 182-183 |

Runs: 46214844522, 46214872640 (96k); 46218143972, 46218169366 (48k);
46221800530, 46221770152 (32k). A deeper pool slows every block (larger
pools to select from, the ring filling); a shallower one starves them
(blocks leave with room). 48,000 / 56,000 is the networked default since
30d0780b. A total is the wrong measure, though: what the next leader can
take is the ready count, pending minus what is already in unfinalized
blocks.

d1e91109 added that hold (node/vr_hold.tl, `TL_RPC_HOLD_READY`, off by
default): the RPC holds while pending minus the transactions in blocks
not yet finalized reaches the limit. At 24,000 ready, against the 48,000
total default, it lost in both phase orders:

| Arm | Included tx/s | Inclusion p50 / p99 | Interval p50 | Txs a block, mean (min) |
|---|---|---|---|---|
| 48,000 total (A first) | 22,430 | 2.0 / 4.9 s | 574 ms | 11,805 (1,243) |
| 24,000 ready | 21,586 (-3.8%) | 1.4 / 4.5 s | 449 ms | 9,862 (449) |
| 24,000 ready (B first) | 20,782 | 1.3 / 3.7 s | 422 ms | 8,949 (0) |
| 48,000 total | 22,263 (-6.6% for ready) | 2.0 / 5.0 s | 578 ms | 11,649 (1,433) |

Runs: 46247838726, 46247871731. Holding on the ready count keeps fewer
transactions waiting, so blocks come faster but leave smaller, some empty,
the same starvation as the 32,000 total hold. The total hold stays the
default; the ready hold stays behind its knob.

## Committed copies (2026-11-29)

Duplicate intake on the network, measured with per-validator counters in
the mempool process (node/val_glue.tl, the stats line's "dup", "us" and
"cpu" groups; scripts/netbench/breakdown.py prints them per validator).
There are no redundant copies on the wire: each validator gossips its own
RPC's transactions once to each peer (gossip out = its RPC admissions,
621-634k a phase) and never forwards a peer's (pl_sink_peer), so each
receives 3 x 630k = ~1.89M and every one is the only copy it gets. The
waste is in time: under load a peer's intake queue (VG_IQ_CAP, 16 MiB) runs
seconds behind, and the validator that gossiped a transaction often leads
a block with it before the copy reaches admission. Each such copy was
hashed, posted to a recovery worker, decoded and validated (state reads)
in the mempool process only to be refused as an expiring nonce already
included ("other"): 0.49-0.72M of ~1.4M admissions a validator a phase,
98-100% of them committed and every one with a recovery job spent, 33-48 s
of the mempool process's 90 s phase (67 us each), while 0.27-0.48M new
transactions fell off the full queue.

TL_GOSSIP_DUPF (default 1; 0: off) drops a copy whose hash the RPC's
receipt index holds (rs_tx_by_hash: in a committed block) when it is
queued, before its recovery job is posted, and before admission. Only
committed transactions are dropped, which the pool refuses anyway, so what
admission takes and gossips (to tempolang, tempo and zempo peers) is
unchanged.

A/B, matrix setup, uncapped (--max-pending 0), the same commit with the
filter off (harness TL_GOSSIP_DUPF=0) and on, both phase orders, TL_VXLOG=1;
runs 46274654377 (off first) and 46274663116 (on first):

| Run / phase | Arm | Included tx/s | Inclusion p50 / p99 | Interval p50 | Verify us/tx | Copies refused / dropped early (per validator) | New gossip admitted | Queue-full drops | Admission ms on copies |
|---|---|---|---|---|---|---|---|---|---|
| 46274654377 ph1 | off | 25,570 | 2.19 / 5.66 s | 547 ms | 14.9 | 646-724k refused | 668-738k | 381-479k | 42,980-48,461 |
| 46274654377 ph2 | **on** | **25,740** | 1.49 / 3.23 s | 445 ms | 14.7 | 311-356k dropped (190-214k before the job) | 1.40-1.48M | 0-7k | 1,324-1,718 |
| 46274663116 ph1 | **on** | **25,955** | 1.73 / 3.64 s | 515 ms | 14.7 | 235-372k dropped (142-262k before the job) | 1.40-1.47M | 0.3-13k | 1,377-2,115 |
| 46274663116 ph2 | off | 25,700 | 2.19 / 5.64 s | 554 ms | 14.9 | 485-661k refused | 772-933k | 275-395k | 33,108-43,207 |

+0.7% and +1.0% included, inclusion p50 -32% / -21% and p99 -43% / -35%,
twice the peers' transactions admitted into each pool. CPU does not fall:
the mempool process polls (102-124 s a phase either way), the front
workers (41-47 s) never see gossip, and the consensus process (68-72 s)
is unchanged; the freed mempool time goes to admitting new transactions,
and 142-262k recovery jobs a validator a phase are never posted.

## Next

- A fresh 3-round matrix against Rust with the new default and
  `SEND_ARGS="--max-pending 0"` (aws.sh, f0638523), so neither arm is
  capped by txgen's window; there the gain shows as capacity (full blocks,
  cheaper verify) rather than latency. Spend on the lead's OK.
- W3: the ~180 ms per block between a peer block's arrival and its verdict
  beyond execution; next-leader forwarding.
- W2/W4: drop committed transactions from the pools at commit, not in
  selection.

## Speculative builds on RPC-fed validators (87be2bab), A/B (2026-11-29)

87be2bab gated the next leader's speculative build on vg_fed() (a mempool file or the RPC pool) instead of mp_fd alone, so harness validators (RPC-fed) build speculatively for the first time. A/B on AWS, 4 x c6id.8xlarge, uncapped (--max-pending 0), both phase orders: A = main 51dc0793, B = the same with 87be2bab reverted (wip/w3-ab-nofed 04e7078b). Runs 46296746152 (A first) and 46296762326 (B first), read with scripts/netbench/breakdown.py.

| Arm | included tx/s (run 1, run 2) | blocks | tx/block | interval p50 | interval fit | inclusion p50 / p99 | build on the thread | spec built/used per validator |
|---|---|---|---|---|---|---|---|---|
| A, speculative builds on | 25,905, 26,157 | 196, 196 | 11,895, 12,011 | 489, 470 ms | 329-305 ms + 10.5-12.7 us/tx | 1.50-1.54 / 3.14-3.16 s | 5.1-6.9 ms | 155-190 / 123-147 |
| B, off (reverted) | 25,986, 25,805 | 177, 177 | 13,213, 13,121 | 532, 535 ms | 125-131 ms + 28.6-28.8 us/tx | 1.57-1.65 / 3.58-3.65 s | 253-259 ms | 0/0 |

- **Included tx/s ties (+0.5%)**: txgen sent ~26.1-26.6k/s in every phase and every send was included, so the offered rate caps both arms. This A/B cannot show a throughput gain.
- **What changed is the block pipeline**: the build left the validator thread (5-7 ms vs 253-259 ms), the interval's per-transaction slope fell from ~28.7 to ~10.5-12.7 us/tx (its fitted asymptote from ~35k to ~79-95k tx/s), blocks came 10% more often, and inclusion p99 fell ~12%. The fixed part of the interval rose (305-329 vs 125-131 ms): the cadence (400 ms after the parent) is now what spaces blocks.
- To measure the throughput effect, the offered load must exceed ~26k sends/s (more txgen pipes or senders), so the node rather than txgen is the cap.
