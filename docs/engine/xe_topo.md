# xe: process topology and cross-core handoffs

Status: 2026-11-28, TPC lane. Code: [src-tl/xe/xe_ring.tl](../../src-tl/xe/xe_ring.tl) (SPSC rings, byte arena, epoch barrier, prefix xq_), [src-tl/xe/xe_topo.tl](../../src-tl/xe/xe_topo.tl) (roles, fork once, pin, supervisor, shard pool, prefix xn_), syscall leaves in [src-tl/xe/xe_sys.tl](../../src-tl/xe/xe_sys.tl) (xo_). Tests: src-tl/tests/xe_ring.tl, src-tl/tests/xe_topo.tl (`GROUP=xe bash scripts/test.sh`). Benchmarks: scripts/engine/xe_sys.sh (tl and its C floor, scripts/engine/xe_sys.c) and scripts/engine/xe_c2c.c (hardware floor: line latency matrix, wake latency, cross-CCD streaming).

All numbers are from the bench box (m4-metal-large, EPYC 9254, governor performance, 4.04-4.06 GHz on 0-7), N=3 medians, at the commit named on each table.

## 1. The machine

CPUs 0-5 are CCD0, 6-11 the next CCD (24-47 are SMT siblings), one NUMA node. The node's CPUS=0-7 are 6 cores of CCD0 plus 2 of the next.

| What (C floor unless noted) | Same CCD (0:1) | Across CCDs (0:6) | Basis |
|---|---|---|---|
| One cache line, one way (ping-pong / 2) | 40-50 ns | 170-185 ns | xe_c2c matrix, e65bdd2e |
| Wake: consumer spinning, publish to running | 70 ns (p99 90) | 210 ns (p99 310) | xe_c2c wake |
| Wake: consumer in FUTEX_WAIT | 2.93 us (p99 3.9) | 4.0 us (p99 5.1) | xe_c2c wake; tl xq_ 3.05 / 4.20 us |
| Ring stream, plain stores, consumer reads every word | 64 B 2.7 ns, 256 B 9.2, 512 B 16.8 (24-30 GB/s) | 64 B 25.6 ns, 256 B 98, 512 B 191 (**2.5 GB/s**) | xe_c2c stream |
| Same, consumer prefetch or a touch pass first | slower (4.4 / 11 / 19) | no change | xe_c2c stream |
| Same, **producer non-temporal stores** + sfence before the index | 64 B 4.2, 256 B 9.7, 512 B 19.1 | **64 B 4.7, 256 B 9.6, 512 B 18.0 (26-28 GB/s)** | xe_c2c stream |
| Epoch barrier, flat, spin (tl xq_) | P=2 64 ns, P=4 134-147, P=6 272 | P=8 (0-7) 695 ns | xe_sys qbar, dd6bc7ad; central is equal or slower at every P |

Consequences, each a design rule below:

1. **A line that crosses CCDs dirty costs ~25 ns of consumer time even when streamed**: the consumer cannot overlap remote dirty-line fetches (prefetch and touch passes don't help). Non-temporal stores in the producer send the payload to DRAM, which the consumer then streams at full speed: 5-10x. So **every ring whose ends are on different CCDs writes its payload non-temporally** (xq_ option XQ_O_NT); rings inside a CCD use plain stores (NT costs ~50% there at 64 B).
2. **Batch 16-256 per index store**: one index line per batch both ways, so the per-entry cost is the payload lines alone. At batch 1, a 64 B record costs ~60 ns in tl within a CCD; at batch 64 the index cost is under 1 ns per entry.
3. **futex is not on the steady-state path**: a wake costs 3-4 us of latency plus the waker's syscall. Hot roles spin with pause (65,536 polls, ~2 ms) before sleeping, and cold roles sleep at once. Every sleep has a 200 us backstop, and the backstop count is in the profile line (xn_prof). With xo_fence between the index store and the sleep-flag read, no wakeup can be lost, so a nonzero backstop count is a bug to look at, not a tuning knob.
4. **Barriers stay inside one CCD**: 6 participants cost 272 ns, while 8 across two CCDs cost 695 ns. Per block (two barriers per block of 20-40k tx) this is under 0.1 ns/tx either way. It matters only for block latency, and only if a design adds barriers per sub-batch.

## 2. Topology

`XE_TOPO` (xe_topo.tl). The default for CPUS=0-7:

| CPU | CCD | Role | Kind | Load at 100k tx/s (cost model) |
|---|---|---|---|---|
| 0 | 0 | L leader: selection, key intern, write-set merge, r3 publish, block epoch | hot | <= 10 us/tx serial, target ~2-4 |
| 1, 2, 3 | 0 | S0-S2 shards: phase A (own senders), barrier, phase B (credits) | hot | kernel 0.1-0.2 us/tx + gather/write-back |
| 4 | 0 | A admission: seen/fee checks, pool slab, prefetch | hot | 1.5 us/tx target |
| 5 | 0 | Z sealer/finalizer, P persister, R0 root worker | cold | Z ~2 us/tx, R ~5 us/tx over all R |
| 6, 7 | other | F0, F1 front workers (+ R1, R2) | cold (waits on io_uring) | decode + ecrecover: 8 + 7.2 us/tx target |

Why this shape:

- **The block chain stays on CCD0.** L -> shards (command line, ref array), the phase-A barrier, the shards' delta rings, the slices back to L, and L -> Z are all in-CCD handoffs at 40-50 ns a line and ~2.5 ns per streamed line.
- **The front workers take the far CCD.** Their traffic to A is the largest per transaction: an XR record (256 B) plus raw bytes (~300 B), about 9 lines. It crosses once, with non-temporal stores, at ~2.4 ns a line, instead of 25.
- **Hot and cold roles.** L, S and A spin and own their cores; the table rejects a hot role sharing a CPU. F, Z, R and P sleep between bursts and may share. The r3 workers hash mostly at a block's close and at hash-ahead flushes, so they fit beside F and Z.
- **Fork once, pin, attach.** xn_start forks every role exactly once at startup, pins it, sets PDEATHSIG, and attaches every shared region (Linux does not copy a shared mapping's page tables at fork, so a non-attached child faults on every first touch). The test asserts 0 page faults in steady-state blocks. This removes the three causes of par_build's 2x per-transaction worker penalty ([par_build.md](par_build.md) section 1: per-block fork cost, zero-fill and copy-on-write faults, a cold state table): workers are warm for the life of the node, and a sender's shard keeps its balance columns in its own L2 across blocks.
- **A supervisor, not L, is the parent.** It sleeps on a futex and reaps. Any role that dies before L's stop takes the whole topology down (SIGKILL and reap, exit 97), and the supervisor's own death takes every role down through PDEATHSIG. L stays a pure hot loop.
- **Tokens never cross a process.** Rings carry plain ids (slot refs, block numbers, offsets). Each process mints its own tokens after the fork: XqP/XqC/XqB (ring ends, barrier) and XnMe (the role) are `until fork` units, checked against the role in a MADV_WIPEONFORK word, and a step under the wrong role halts naming pid and site. The protocols are sessions: XqBatch (RgFree -> by xq_pub on the producer, RgFull -> by xq_rel on the consumer: a batch reserved and never published is 124, released twice 123), XnEpoch (a shard's block: begin -> phase A barrier -> end), XnBlock (L's post -> join), XnChild (the worker pool: parked in a pid table, drained on every exit).

## 3. Handoffs per transaction

Lines are 64 B cache lines moved per transaction, consumer cost at the C floor measured in section 1. tl's xq_ path costs more today (section 4).

| Handoff | From -> to (CPUs) | Payload per tx | Lines/tx | Consumer ns/tx | Serial? |
|---|---|---|---|---|---|
| F -> A: XR record + raw bytes (A copies both into its pool slab, then xq_arel) | 6,7 -> 4, cross, NT | 256 B + ~300 B | ~9 | ~22 (NT); ~225 plain | no |
| A -> L: slot refs | 4 -> 0 | 4 B | 0.06 | <1 | L |
| L reads the XR hot line (line 0) from A's slab | 4 -> 0 | 64 B | 1 | ~5-10 (independent loads, batched) | L |
| L -> S: block command line + ref array; each shard reads its txs' hot lines | 0 -> 1-3 | 64 B | ~1 | ~5 | no (parallel) |
| S_i -> S_j: credit deltas | 1-3 | 16-32 B | <=0.5 | ~1-2 | no |
| S -> L: write-set slices (5.75 entries of 72 B) | 1-3 -> 0 | 414 B | 6.5 (11.5 in 128 B slots) | ~15 (26) | **L** |
| L -> write-set ring + old values | 0 | 414 B written | 6.5 | ~15 | **L** |
| L -> r3: one 128 B record per write today; with r3's WSR records (in progress), one record per worker per slice, and the workers scan the write-set ring in place | 0 -> 5,6,7 | 736 B today; ~230 B scanned per far worker with WSR | 11.5; ~3.6 | ~28 in CCD; to 6-7 ~290 plain, ~28 NT; with WSR ~90 plain, ~9 if L writes the ws ring NT | L writes; R reads |
| L -> Z: receipts + block close; Z reads raw bytes from A's slab for the tx root and body | 0, 4 -> 5 | ~200 B + ~300 B | ~8 | ~20 | no |
| L -> A: fin / requeue refs | 0 -> 4 | 4 B | 0.06 | <1 | no |
| A -> F: answers (tx hash per request) | 4 -> 6,7 | 32-64 B | 0.5-1 | ~3 NT | no |

Totals: ~45 lines per transaction cross a core. At the floor with NT on the cross-CCD rings, that's **~0.15 us/tx of consumer CPU across all roles**, and **~60 ns/tx on L's serial path** (slices in, write set and r3 records out): under 1% of the 80 us/tx total and the 10 us/tx serial budgets. Without NT, the cross-CCD rings add ~0.5 us/tx (A and the far r3 workers).

The serial item to watch is L touching ~25 lines per transaction to move write sets: shards -> slices -> L's ring -> r3 records. Two ways to design it out, owned with the state interface and the root engine:
- Keep slice entries at 72 B packed, not in 128 B slots: 6.5 lines, not 11.5.
- Let r3's workers read the write-set ring plus the key table directly, partitioned by nibble. That's the option already named in [xe_state_iface.md](xe_state_iface.md), now in progress as r3's WSR records (each slot entry carries the key's r3 nibble in word 0). L then writes each entry once instead of three times, and writes the ws ring with NT stores so workers on the far CCD scan it at in-CCD speed.

## 4. tl vs the floor

Bench box, N=3, b=256, ns per record, at 4ebddfc8 (the seeds after the instruction-selection change), with the C floor (scripts/engine/xe_sys.c) beside it:

| Ring | Same CCD (0:1) plain / NT | C plain / NT | Across CCDs (0:6) plain / NT | C plain / NT |
|---|---|---|---|---|
| 4 B refs | 1.81 / 2.09 | 1.72 / 4.96 | 6.99 / 2.13 | 5.81 / 4.94 |
| 64 B | 6.93 / 5.24 | 6.80 / 3.73 | 27.9 / 5.26 | 27.3 / 3.72 |
| 256 B (XR) | 20.0 / 18.2 | 22.0 / 12.0 | 104 / 18.2 | 103 / 12.1 |

One process, both ends (the API and copy cost alone): 4 B 1.5, 64 B 4.8, 256 B 17.0.

tl's plain stores are now at the C floor. At 19e1a3bd the same runs cost 30.1 ns (64 B) and 71 ns (256 B) within a CCD, and 132 / 498 across CCDs. The cause was the old seed's expression temporaries: one stack store between payload stores. A C probe on the box (scripts/engine/xe_rfo.c) writing lines the consumer's core holds costs 6.6 ns a line with no extra store, and 30.0 with one stack store per data store (28.2 with prefetchw). The store sequence breaks up, so each line goes out half written. The newer seeds keep temporaries in registers, which removed it. prefetchw of a reservation helps only 4 B rings (1.79 -> 1.24 within a CCD, 7.1 -> 3.8 across) and slows 64 and 256 B rings, so it is not used.

Rules:
- XQ_O_NT on every ring of 64 B entries or more whose ends sit on different L3s (xn_qnew does it from the table), and on the arena across CCDs: 5-6x for 64 and 256 B records.
- Inside a CCD, use plain stores for 4 B rings and the arena. For 64 B and 256 B rings, NT is slightly faster in tl (5.2 vs 6.9, 18.2 vs 20.0), so either works.
- Barrier and wake are at the C floor (section 1).
- What's left against C is the NT copy itself (64 B NT 5.2 vs 3.7, 256 B 18.2 vs 12.0): xo_ntcpy is a call2 into a JIT page per piece. It goes away with the compiler's store64_nt builtin.

Budgets these numbers support (per batch, payload excluded): publish or release <= 1 index line + 1 fence (~50 ns); per 64 B entry <= 8 ns with NT across CCDs. The xq_ and xn_ hot functions carry @insns at tl0c's static bounds, the waits linear in their polls (C + K * polls); the JIT stubs they reach count their @jit bounds (xe_sys.tl XO_J*, which tests/xe_jit decodes).

## 5. io_uring on the network path

Front workers already batch each loop's reads and sends through io_uring (3c781b48: one io_uring_enter per loop for the reads and one for the sends, ~60 sockets per enter). The measurement there shows that syscall entry is not the front's cost: sendto's TCP path is ~10 us per answer (loopback delivery into the client's socket on the sender's CPU, then netfilter), while recovery is 25% and parsing ~15%. What io_uring can still remove in the xe front:
- recvfrom/sendto per request -> multishot recv with a provided-buffer ring and one SEND per connection per loop: 2.1 -> 0.12-0.19 syscalls per request, 0.26-0.40 us/tx (C reference, dev machine, direction only).
- The eventfd plus 2 ms timer wait for answers from A -> IORING_OP_FUTEX_WAIT on the A -> F ring's index word (kernel 6.7): one wait for sockets and answers.
- A copy: decode hex straight into the F -> A arena (xq_aput) instead of a staging buffer.

Together that's ~0.3-0.5 us/tx of the front's ~40 us/tx today, so it's worth building inside the xe front rewrite, not on its own. The front's real costs are decode, recovery and the TCP send path.
