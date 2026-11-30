# xe: the leader only orders (TL_XE=4): execution, state, receipts and roots off L

Status: 2026-11-30, SCHED. Decided: option A, one batch core for the hot segment (section 4's result, from the
xe-tb lane's A/B, docs/engine/xe_tigerbeetle.md); no account sharding for the hot shape. Built behind TL_XE=4:
stage 1, the sealer (section 6), the stage interface every off-L stage builds on (section 7), and stage 2, the
ring and seen table exact in xe's arenas, with the decision on store/state.tl's owner (section 8). Everything
here that is not cited to a run is marked (est.).

Goal context: 1M tx/s in memory on one bench box (m4-metal-large, EPYC 9254, 24 cores in four CCDs of six:
CPUs 0-5, 6-11, 12-17, 18-23; SMT siblings 24-47; one NUMA node), milestones 100k / 200k / 500k / 1M, every block
imported by a STATE_FILES=full validator with identical roots. At 1M tx/s a serial stage gets 1 us per
transaction at 100% busy, so the leader (L) must head to about 1 us/tx of serial work, from ~7.3 today.

## Terms

- **xe**: the in-memory execution engine (src-tl/xe/, docs/EXEC_ENGINE.md). **TL_XE** picks its mode: 3 runs each
  block's hot segment on xe's kernel on the leader (today, docs/engine/xe_x3.md); 4 is this design.
- **L**: the leader, the consensus process's thread that proposes blocks (selection, execution, seal) and runs
  consensus. "Off L" means in another process.
- **Hot shape, hot segment, general segment**: a hot transaction is a 0x76 (Tempo) TIP-20 transfer or
  transferWithMemo whose sender pays its fee, on the expiring nonce (docs/engine/xe_parallel.md lists every
  condition). A block is ordered [hot segment][general segment]; the general segment (everything else: mints,
  channel opens, zone and vault calls, sponsored transactions) runs on the node's generic execution path.
- **Admission, refs**: xe's intake decodes, hashes and recovers each transaction once into a 256-byte record
  (XR) in a shared slab; admission checks it and publishes its slot number (a ref, 4 bytes) on a ready ring that
  L pops.
- **Ring and seen table**: the expiring nonce's replay protection (NonceManager): 3,000,000 ring slots of replay
  hashes written in order (ring_ptr the next), and seen[hash] = the transaction's valid_before. Position j of a
  block's hot segment writes slot ring_ptr + j.
- **Arenas**: xe's struct-of-arrays state in shared memory (xe_kern.tl): balance columns by account index and
  token, account flags, the ring and seen table, the fee manager's cells. Under TL_XE=3 they are a cache of the
  node state, filled per block.
- **Node state**: store/state.tl's tables in the consensus process (accounts, storage slots, overlays for
  candidate blocks), which execution, the RPC and finalization read and write.
- **Result cell**: per block position, status | gas used << 8 in 8 bytes. **Write set**: one 40-byte entry per
  key a block wrote, with its final value (xe_st.tl), in a shared ring; a WSR is r3's record naming a range of it.
- **r3**: the state-root engine: forked workers that keep the tries resident and apply streamed writes
  (docs/engine/r3.md).
- **Flags**: transactions the conservative check refuses to run in parallel (Q5); flagged ones are deferred.
- **E, S, Z**: processes this design adds: E the batch executor (option A), S the node-state owner, Z the
  sealer (receipts and roots).

## 0. Summary

- **Decided: option A** (section 4). The serial kernel runs the hot segment at 85-158 ns/tx on one core
  (20k-10M accounts); shards buy 1.9-2.4x for 2.8-5.7x the core time. L keeps ordering, the kernel and x3's
  per-candidate bookkeeping; every other stage leaves L into a bounded pipeline of processes (section 7).
- **L orders, nothing else** (Q1): pop admitted refs, fix each position's ring slot (ptr + i, implicit), hand
  the block's ref list to execution and the sealer, and run consensus. ~0.05-0.1 us/tx (est.) once the stages
  below are off it.
- **Two ways to execute the hot segment**, kept as alternatives until the A/B: (A) one batch core runs the
  whole block's state machine, in the style of TigerBeetle's single-threaded state machine; (B) account shards
  run xe_parallel.md's conservative two-phase rule. For the hot shape alone A is cheaper per transaction (the
  serial kernel is 80-115 ns/tx; B's three passes cost 2.3-2.5x that); B (or A plus footprint workers) is what
  the general segment needs, whose transactions cost tens of us each on the generic path (est.).
- **What both need**, built first behind TL_XE=4: receipts, bloom and roots off L (a sealer process: stage 1,
  built), the hot segment's final values going to r3 as write-set ranges instead of through the node state
  (stage 3), the node state owned by a process other than L (stage 4), and the state root not waited on
  (stage 5).
- **Authority** (Q2): xe's arenas and its write set are the tip's state for the hot shape; store/state.tl is a
  replica a state owner process (S) applies the write set to, off L, for the general segment, the RPC, proofs,
  finalization and restarts.
- **At 1M tx/s the node needs ~29 cores at today's per-transaction costs (est.)**, against 24: intake (front
  workers ~10, recovery 7.1) and r3 (~5) dominate, not L or execution (section 3, Q6).

```mermaid
flowchart LR
  F[front workers: decode, hash, recover] --> A[admission: dedup, seen, fee, debit check]
  A -- refs --> L[L: order, consensus]
  L -- block refs --> X{execution}
  X -- A: one batch core --> E[E: kernel over xe arenas]
  X -- B: P shards --> S1[shards: debit check, merge check, apply]
  E & S1 -- result cells --> Z[sealer Z: receipts, bloom, receipts root, tx root, body]
  E & S1 -- write set: final values --> WS[(write-set ring + key table)]
  WS -- WSR ranges --> R3[r3 workers: state root]
  WS -- apply --> S[state owner S: store/state.tl, general segment, RPC, overlays, finalize]
  R3 -- root N --> Z
  Z -- sealed block N --> L
```

## 1. Where L is today (TL_XE=3)

Bench box, txgen tip20 at 150k offered, bloat1gf, MEM_CAP=24G, TL_XE_SRC=1 (xe's intake, no mempool process),
TL_FULL_R3=1, per landed transaction, from docs/REAL_STATE.md (each row's own run and commit):

| L's item | us/tx | run |
|---|---|---|
| records prep (admitted records: index columns only) | 0.061 | "Admission's account indexes as the kernel's", fe2081d, N=3 |
| ring and seen fill (x3_ring_need: three node reads a transaction) | 0.52-0.53 | same |
| cold fills | ~0.1 | same (x3 fill 0.634 less the ring's) |
| kernel and the segment's keys | 0.23-0.24 | same |
| emit: node-state writes and the early r3 stream | 0.42-0.44 | same (0.69-0.72 less receipts) |
| emit: receipts (x3_tail, the receipts trie, kept receipts) | 0.27-0.28 | same |
| roots: receipts root, r3's stream at the root and wait | 3.10-3.16 at 2 r3 workers (wait 2.48-2.51); wait 0.67-0.71 at 4 | same; "the root wait", 4 workers, 24G |
| seal (tx root, block bytes, ovl_seal, keep, receipts save) | 0.75 | "the ring slots' record handles", 87be2ba |
| finalize (decode again, pool, ovl_commit) | 1.20 | "L split", d0cf3f7 |
| broadcast | 0.12 | same |
| **L's CPU (psamp, loadprof breakdown.py)** | **7.30-7.35** | fe2081d, N=3; ~37% busy at ~49.7k landed tx/s |

Landed tx/s is intake-bound at ~49-52k (L is ~37% busy). The kernel is 0.24 of 7.3: L's time is in moving
values into and out of the kernel's columns (fill, emit), the roots, the seal, finalize, consensus and intake's
pump on the same thread.

## 2. The two options for execution

Both run only the hot segment (docs/engine/xe_parallel.md's hot shape: a 0x76 TIP-20 transfer or
transferWithMemo paid by its sender on the expiring nonce). Both leave per position j a result cell (status |
gas << 8, 8 bytes: xe_par.tl XE_RES) and a write set (the final value of each key touched, once a block:
xe_st.tl's 40-byte entries, ~6 a transaction), which every later stage reads.

### Option A: one batch core (TigerBeetle-style)

TigerBeetle runs its whole state machine on one thread: a batch of up to 8,190 events is committed in one
call, after a prefetch phase has brought every object the batch touches into memory, so execution never waits
on IO; IO, replication and LSM compaction run asynchronously around that core, and all memory is allocated at
startup. Applied here: one pinned core E runs the block's hot segment as one batch (xe_kern.tl's xe_batch:
software prefetch 8 ahead, struct-of-arrays columns, no allocation; xe_mem.tl's startup allocator already
follows TigerBeetle's static allocation), over arenas that are authoritative (nothing is filled from the node
state: the ring and seen table loaded once at startup, the balances of every account admission indexes), and
emits result cells and the write set. Everything else (receipts, roots, the node state, the RPC) consumes those
asynchronously.

| item (option A, 1M tx/s) | us/tx | basis |
|---|---|---|
| kernel, one core, 20k / 1M accounts | 0.095 / 0.115 | EXEC_ENGINE.md table 3 with 8-byte seen cells (38f6267); 13034ada's codegen reports a further -15.6% / -18.8% |
| kernel at 10M accounts (balance columns past one CCD's 32 MiB L3) | 0.15-0.25 (est.) | DRAM-bound with prefetch; xe-tb measures it |
| result cell + write set (6 entries x 40 B, plain stores in-CCD) | ~0.05 (est.) | EXEC_ENGINE.md section 1 row "write-set emit" |
| **E total** | **~0.2-0.3 (est.)** | one core ~20-30% busy at 1M tx/s |
| general segment on E (public-mix: 9% of transactions at ~20-40 us each on the generic path, est.) | 1.8-3.6 averaged | **does not fit one core**: needs footprint workers or general kernels |

What A buys: the cheapest CPU per transaction (one pass, no routing, merge or barrier), byte-identical
semantics by construction (it is the serial kernel), no flags. What it risks: one core is the whole hot
segment's critical path (fine at ~0.25 us/tx), and the general segment cannot run there at public-mix's share.

### Option B: account shards

docs/engine/xe_parallel.md's design, built as xe_par_block (src-tl/xe/xe_par.tl): account idx belongs to shard
idx % P (or a contiguous range), a replay hash to the shard owning its home cell. Per block, separated by
barriers: route (each position to its sender's shard), debit check (xe_par.tl's phase A: each shard runs its own
senders' transactions in block order against committed balances less their own earlier debits, writing nothing),
merge check (credits and nonce exclusions), then apply (B1: balances and evictions, B2: ring slots and inserts).
The calling process only takes the first flagged position (a transaction the check refused) and the fee totals.

| item (option B, 1M tx/s) | us/tx of CPU | basis |
|---|---|---|
| xe_par_block, P=6 in CCD0, 20k / 1M accounts | 6 x 0.0545 / 6 x 0.0672 = 0.33 / 0.40 (wall 0.055 / 0.067) | xe_parallel.md "Measured", 4d0cbfa, N=3 |
| P=8 across two CCDs | 8 x 0.085 = 0.68 | same: barrier waits ~350 us a block |
| P=1 (the three passes alone) | 0.26 / 0.34 | same: 2.3-2.5x the serial kernel |
| result cells and write-set slices (in xe_par already) | included | xe_par.tl "Write set" |
| cross-CCD records, if shards span CCDs | 4.7 ns per 64 B line with NT stores, 25-35 plain | xe_topo.md section 1 |

What B buys: no single core on the execution path (it scales with P within a CCD), each shard's columns in its
own CCD's cache at large account counts, and the machinery the general segment needs (footprint scheduling,
xe_parallel.md's second half). What it costs: 2.8x the CPU of option A at P=6 for the hot shape, barriers per
block, and flags (Q5).

### The likely shape: A for the hot segment, B's footprint rule for the general one

At 1M tx/s the hot shape needs 0.1-0.25 core of execution either way, so the per-transaction CPU of A wins unless
xe-tb finds its single core above ~0.7 us/tx at the target account count. The general segment cannot run on
one core at public-mix's 9% (est. above); it needs xe_parallel.md's footprint scheduling (general ops in the
parallel segment when nothing else there can tell the order apart) on general workers, or fast kernels for its
common ops (mint, MPP channel open, zone deposit and withdrawal). The decision rule is in section 4.

## 3. What both options need: the six questions

### Q1. What L does per transaction

Pop the ref from admission's ready ring (4 bytes), write it into the block's ref list (4 bytes), and nothing
else: position j's ring slot is ptr + j (mod 3,000,000), fixed by the order; the block descriptor (refs, n,
ptr, block facts) goes once to execution and once to the sealer. Measured today: selection (a ring pop) 0.01
us/tx (L split, d0cf3f7). Per block, L keeps consensus (votes, view changes, finalization certificates: O(1) a
block), the finalization poll's ref list (O(n) at 4 bytes) and the seal's post. At 300k transactions a block
the per-block costs amortize to nothing, so L is ~0.05-0.1 us/tx (est.) once every item of section 1 has left
it. What has to leave, and to whom:

| item today on L | us/tx | goes to | stage |
|---|---|---|---|
| receipts, receipts root, bloom | ~0.55 | sealer Z | 1 (built) |
| tx root, block bytes, header hash | ~0.3 of the seal (est.) | Z | 2 |
| emit's r3 stream | ~0.15 (est.) | write set + WSR (Q4) | 3 |
| emit's node-state writes, ring/seen and cold fills | ~1.1 | authoritative arenas + state owner S (Q2) | 4 |
| kernel and keys | 0.24 | E or shards | 6 |
| r3 wait | 0.7 | deferred root (pipelined propose) | 5 |
| finalize (second decode, ovl_commit) | 1.2 | S (commit), Z (the block it built needs no decode) | 4 |
| records prep | 0.06 | admission (already, TL_XE_SRC=1; the last part is index columns) | - |
| intake pump, admission | ~1.9 (est.) | admission's own core (ADMIT) | - |

### Q2. Who holds authoritative state

**Decision: xe's arenas and its write set are the tip's state for the hot shape; store/state.tl becomes a
replica owned by a state owner process S, never touched by L.**

- Hot state (balance columns by xai index and token column, flags, ring, seen, the fee manager's balances and
  collected fees, the ring pointer) lives in xe_mem.tl's shared regions and is exact, not a cache: the ring and
  seen table are loaded once at startup (or after a rewind past the undo window) instead of filled per block
  (x3_ring_need's 0.52 us/tx goes), balances on admission's first sight of an account (admission indexes every
  account before it can be in a block, xe_aix.tl). x3's invariants (docs/engine/xe_x3.md "The ring and the seen
  table": a slot the cache holds holds the node's hash; a seen cell holds the node's value or an expired one)
  then hold for every slot and hash, not only the ones a block filled.
- The block's write set (one entry per key with its final value, and the old value: xe_st.tl's ring and its
  parallel old-value ring) is what the other consumers read: r3 (Q4), S (to apply it) and a fork switch (old
  values, last first). The sealer reads result cells and records instead.
- S owns store/state.tl and everything that reads or writes it: it applies each block's hot write set (today's
  emit writes, 0.42-0.44 us/tx, now S's), runs the general segment on the generic path against a state with the
  hot segment applied (the order sequential execution has), keeps the overlays (ovl_seal, ovl_commit), answers
  the RPC's state reads, and catches up the mpt_mem tries for proofs (sr3_mm_cur). S is a serial stage too, so it
  must stay under ~1 us/tx at 1M tx/s; it does at ~0.5 for the hot write set (est.), not with the general segment
  on it at public-mix's share (option A's note).

What each consumer needs, and the cheapest way to give it:

| consumer | needs | how |
|---|---|---|
| general segment | the hot segment's values for the keys it touches, before it runs | S applies the hot write set first (all of it, or with footprints only the keys the general ops name, xe_fp.tl's kids, then the rest after) |
| RPC: eth_getBalance, getStorageAt, eth_call | state at the last block S applied | served by S; "latest" is S's applied block, at most the pipeline's depth behind the tip |
| RPC: receipts, logs | the block's receipts | the sealer writes them (stage 1 writes the hot segment's kept log lists) |
| finalize / commit | the finalized block's records | S's ovl_commit, as today, on records S's own writes journaled |
| rewinds, forks (candidates) | the state at another parent | S's overlays as today; xe's arenas hold the tip only, so a switch replays the write set's old values backwards to the common ancestor, then the other branch's ranges (xe_state_iface.md "Candidates and fork switches"); for a lone validator rare (decoys, nullified views) |
| restarts | the state | the in-memory node replays from the block store (S), then loads the arenas from state.tl once |

Rejected: a forked writer applying the write set into a state.tl shared with L. state.tl is a single-writer
structure whose record allocators, journal, dirty lists and r3 stream state are process-private variables (a new
seen record every transaction allocates a slot record, journals it and lists it dirty), so two processes cannot
share it without moving all of that into shared memory and serializing them. Keeping state.tl on L and running
the general segment there after the hot write set (today's TL_XE=3) cannot reach 1 us/tx.

### Q3. Receipts, bloom, cumulative gas, receipts root and tx root

A sealer process Z, forked once, builds them from the block's records (XR: sender, recipient, token, amount,
kind, the memo's offset in the raw bytes) and per-position result cells: cumulative gas is a prefix sum, each
hot receipt is 0x76 || rlp([1, cumulative gas, bloom, logs]) with two or three logs of fixed size (node
handler_ft.tl's lanes), the bloom an OR, and both roots ADMIT's ordered trie (src-tl/xe/xe_seal.tl xsl_shape and
xsl_hash: the trie's shape is a function of n, hashed bottom-up 8 messages at a time). General transactions'
receipts come to Z as the executor encoded them. Stage 1 builds this behind TL_XE=4 (section 6): L builds no
receipt, bloom or receipts trie for the hot segment. The box costs ~0.9 us/tx for receipts,
bloom and both roots on one core (docs/engine/exec_iface.md, W5's estimate); at 1M tx/s Z splits by trie (the
transactions trie on a second process: xsl_start's helper) and by levels (est. 0.5-1 core).

### Q4. r3: N producers or one merger

**One producer that posts ranges, no per-entry merger.** r3 has one producer (store/r3.tl "One producer":
R3Prod, a MADV_WIPEONFORK handle), and its WSR records (r3.md "Write-set ranges", xe_r3.tl) already let the
producer post a range of xe's shared write-set ring that every worker reads in place, routing each entry by its
hashed slot's first nibble (carried in bits 40-44). So the executors write their entries straight into
disjoint sub-ranges of the block's range (shard s at [off_s, off_s + n_s), or E all of it), with non-temporal
stores across CCDs (xe_topo.md rule 1), and the producer posts one WSR per sub-range per worker (r3_wsr_w), O(P x
R) a block. N producers as N x R SPSC rings would work since the shards' keys are disjoint, but they need an r3
change (ROOTS) and buy nothing over WSR. What the write set needs that it lacks in the in-memory node today:

- kids for every hot key: the 3,000,000 ring slots interned once at startup (~0.2 s per million), balances per
  (account, token) on first sight, and one new seen key per transaction. The seen key's kid needs keccak(seen
  slot) (r3's hashed slot): one 32-byte keccak, 63 ns batched 8-way. The front worker already hashes the seen
  slot (XR_SEEN) in its batch; it should hash its trie key too, and admission intern it (the key table's owner
  is the consensus process, admission's and L's today);
- r3's provider over state.tl (xe_r3p_mem.tl) and sr3_mm_cur's catch-up read state.tl's tries as r3's base;
  S's applied state must equal what r3 rooted at each catch-up (it does once S applied the block).

### Q5. Conflicts

The conservative rule (xe_parallel.md) flags a hot transaction when, on committed state less the sender's own
earlier debits in the block, its fee or amount does not fit, the sender's bound reaches 0, the recipient's
committed balance is not above all of its own debits (the zero rule), or its replay hash or ring slot meets
another position's (duplicates, an insert evicted later in the block, slot reuse past R = 3,000,000). The builder
defers a flagged transaction to the next block (xe_par_block returns 1 + its position and wrote nothing); a
verifier runs the block serially (option A has no flags at all).

Expected rates (est., to be counted by stage 6's shadow check on real blocks): on txgen's tip20, ~0: senders hold
far more than a block's debits (~14 transactions per sender per block at 18k a block and 1,250 senders), every
recipient is an existing holder with a nonzero balance, and no replay hash repeats. On public-mix the hot 91%
behave the same; a transfer to an account with no balance is flagged by the zero rule, but it is general under
TL_XE=3 too (0 -> x is a TIP-1060 credit, XE_SLOW 116-118); the general 9% are scheduled by footprint
(xe_parallel.md "Footprint scheduling": over 20,000 adversarial blocks the builder admitted 8,739 general ops to
the parallel segment and kept the rest serial, with no mismatch). The property tests (xe_prop, xe_pprop,
xe_fprop) are what any shard kernel must pass.

### Q6. Cost model at 1M tx/s

Per transaction, all roles, on the 24-core box; measured rows cite their run, the rest are estimates.

| stage | process | us/tx today | us/tx needed | cores at 1M | basis |
|---|---|---|---|---|---|
| front: HTTP, JSON, hex, decode, answer, syscalls | F | 12.5 user + ~10 system | 5 (est.) | 5 | xe_intake.md 1a, 8e72567f |
| sender recovery (8-lane IFMA, batch 256) | F | 7.1-7.3 | 4 (est.) | 4 | same; ENGINE.md 8 |
| admission | A | 1.8 | 0.5 | 0.5 | same |
| **L: order, consensus** | L | 7.3 | **<= 0.7** | 1 | section 1 |
| hot execution, option A / B | E / shards | 0.24 (on L) | 0.2-0.3 / 0.33-0.40 | 0.3 / 0.4 | section 2 |
| general segment (public-mix) | workers | tens of us a general tx (est.) | 1.8-3.6 averaged | 2-4 | section 2 |
| node state: hot write set applied, RPC, overlays | S | 0.42-0.44 (on L) | 0.5 | 0.5 | section 1 |
| r3 roots | R workers | 4.7-5.6 | 3 (est.) | 3-6 | r3.md, R=8, 40k tx a block |
| receipts, bloom, both roots, block bytes | Z | ~0.9 (est., W5) | 0.5-1 | 1 | exec_iface.md |
| finalize (S's commit, the pool's refs) | S, A | 1.2 (on L) | 0.2 | 0.2 | section 1 |
| block store writer | W | 0.36-0.38 | 0.4 | 0.4 | REAL_STATE.md "TL_BS_W=1", 88e77ad |
| **total** | | | | **~18-21 at the needed costs; ~29 at today's** | |

So the box carries 1M tx/s only with intake near half its cost and r3 near 3 us/tx, and txgen (signing 1M tx/s)
cannot share it. Blocks: at today's ~320-350 ms cadence a block holds ~300k transactions, past PR_MAXTX
(32,768), IMP_MAX_TX (65,536), XY_NMAX (32,768) and XSL_MAXN (131,072); those caps grow, or the cadence shrinks
to ~33 ms. Cross-CCD traffic: the hot path stays in CCD0 (L, E or the shards, admission, Z), front workers on the
far CCDs feed admission with NT stores (~9 lines a transaction, ~22 ns, xe_topo.md section 3), r3's workers read
the write-set ring the executors wrote with NT stores (~3.6 lines a transaction).

## 4. The deciding measurements

From the xe-tb lane (docs/engine/xe_tigerbeetle.md), on the bench box, N=3:

1. One core running a block's hot segment as one batch (option A: xe_batch over authoritative arenas, result
   cells and write set included) against the per-transaction loop, us/tx at 20k, 1M and 10M accounts.
2. xe_par_block at P = 2..6 within CCD0 against that core, on the same blocks and account counts, CPU and wall
   per transaction; and the per-block fixed cost (barriers, phase switches) at 20k, 50k and 100k transactions a
   block.

Rule: if option A's core stays under ~0.7 us/tx at the target account count, A runs the hot segment (one core,
no flags) and shards are only for the general segment's footprint-scheduled ops; otherwise B runs the hot
segment too.

**Result (2026-11-30): option A.** The xe-tb lane's A/B (docs/engine/xe_tigerbeetle.md, main 75f23dc1, bench box,
N=3, past 1812e072): the serial kernel runs the hot segment at 84.9 / 109.5 / 157.8 ns/tx at 20k / 1M / 10M
accounts, 6.3-11.8M tx/s on one core; xe_par_block at P=6 gives 1.9-2.2x for 2.8-3.2x the core time and at P=12
2.1-2.4x for 5-5.7x, its barriers growing with the block; TigerBeetle's CPU-level prefetch phase (every key of the
batch gathered first, then executed) is 1.5-2.4x slower than the kernel's rolling prefetch 8 ahead, and is
rejected; TigerBeetle's own replica on this box spends 1.9-3.3 us of CPU per transfer, so on one core only its
state machine fits in ~1 us, not its storage work. So the hot segment runs on one core, with no account
sharding for the hot shape (xe_par_block stays for the general segment's footprint-scheduled ops), and the work
around it leaves L the way TigerBeetle's IO, replication and compaction run around its state machine: a bounded
pipeline of stage processes, each split by key hash when it needs more than a core (writes commute per key).
The lead's estimates from the ~105k profile, us/tx: keys ~0.2, emit and node-state writes ~1.5, receipts and r3
roots ~2.6, seal and finalize ~2.4, then the block store and consensus bookkeeping; L keeps ordering, the kernel
and x3's per-candidate bookkeeping (0.2-0.4). Independently of the A/B: (3) the general segment's cost per op on the generic path on the box
(stage 6's shadow numbers), which sizes the general workers, and (4) the flag rate on tip20 and public-mix
blocks (Q5).

## 5. Stages (each behind TL_XE=4; TL_XE=3 and below unchanged)

After the decision (section 4) every stage below runs in processes of its own against the stage interface
(section 7); owners as the lead set them on 2026-11-30.

| stage | what | owner | status |
|---|---|---|---|
| framework | per-block slots, epochs and phases, done words, outputs, the key-hash split, back-pressure, failure | SCHED: src-tl/xe/xe_stage.tl | interface built (section 7) |
| 1, sealer | the hot segment's receipts, bloom and receipts root (and its kept log lists for the RPC) off L | SCHED: src-tl/xe/xe_x4.tl | built (section 6); the seal stage's receipts part, ADMIT's from here |
| 2, ring and seen | the ring and seen table exact in xe's arenas: x3_ring_need reads nothing per block (section 8, step 1) | SCHED: src-tl/xe/xe_x4.tl | built (section 8): L 6.68 -> 6.33 us/tx |
| emit/keys | the hot segment's final values leave L as the write set (kids, section 7) and r3 reads it (WSR); then the state owner S applies it with the general segment (section 8, steps 2 and 3) | SCHED | next |
| roots | r3 fed from the write set (WSR ranges, streamed through ws_fin), and the deferred root: L never waits for r3 | ROOTS | ROOTS's (deferred root first) |
| seal + finalize | the transactions root and block bytes (Z already computes the tx root, TL_XE4_TXR=1), receipts, header, the RPC's store, logs, finalize's commit and second decode | ADMIT (the RPC store with ALLOC) | ADMIT's |
| block store, consensus bookkeeping | net/bstore.tl's writer (TL_BS_W=1 already off L), the voter's per-block work | ADMIT / consensus | later |
| general segment | xe_par_block's footprint scheduling (xe_parallel.md) for the general ops: the only use of shards left | SCHED | later |

## 6. Stage 1: the sealer (built, behind TL_XE=4)

Code: src-tl/xe/xe_x4.tl (prefix x4_); seams in src-tl/xe/xe_x3.tl (x3_hot's end: x4_hot; xe_hot_put's receipts
loop: x4_put; x3_after: x4_fin and x4_take; x3_sealed: x4_sealed; x3_senders skips when only the sealer turned
the kept receipts on; the XP and RESULT lines: x4_print), src-tl/xe/xe_nb.tl (TL_XE=4 is xe_mode 3 with xe_x4
set; xe_leave calls x4_leave) and src-tl/xe/xe_src.tl (the v0 feed's slab and raw cells are shared mappings
under TL_XE=4). TL_XE=3 and below run as before. Test: tests/node/xe_x3/run.sh's TL_XE=4 arms (GROUP=xe).

**What runs.** The sealer Z is a process forked once, at TL_XE=4's first hot segment, without the leader's
private mappings of 16 MiB or more (MADV_DONTFORK around the fork: store/fork_skip.tl, the rule store/state_r3.tl
uses for r3's workers, from /proc/self/maps: store/state.tl's tables among them), so no page L writes later is copied for it.
It shares a 512 KiB control region, node/import.tl's kept receipts (imp_kept and imp_kept_logs, mapped shared in
place of node/rpc.tl's private ones; imp_keep is on) and the records' slab. A post is L writing a request's
payload into the control region, then its sequence number, then a futex wake; Z answers with the same number. A
round is one execution of the block's general segment: xe_pipe.tl executes the block again without the
transactions that failed (struck) at most 4 times. Per block:

1. x3_hot's end (L): the hot segment's kept receipt words (status 1, cumulative gas, gas used, the offset of its
   log list: 317 bytes a transfer, 507 a transferWithMemo), then the HOT post: each hot position's ref and gas
   used, the base fee, whether the fee part is on, the fee manager's and the token columns' addresses. When no
   general transaction follows, the post is the block's end too.
2. Z: each hot receipt as x3_tail and imp_receipt_tail build it (0x76 || rlp([1, cumulative gas, bloom, logs]),
   the logs by xe_seal.tl's xsl_log and xsl_mlog), its bloom (an address's bits cached per account index, a
   memo's hashed), its log list into imp_kept_logs at its offset (the RPC's kept receipts).
3. xe_hot_put (L): the lanes' gas and the kept counts only. No receipt, bloom or receipts trie for the hot
   segment.
4. xe_leave, after the import's last transaction and before its roots (L): when the round struck nothing (the
   last round), the FIN post: the general positions' refs and kept rows. Z builds each general receipt from its
   kept row and log list (imp_receipt_enc's encoding, its bloom by imp_logs_bloom), then the receipts root over
   all n (xe_seal.tl's ordered trie: xsl_val, xsl_root), while L waits for the state root. A round that struck a
   transaction leaves the FIN to x3_after, after the next round.
5. x3_after (L): the wait for Z's answer; its receipts root replaces the import's (which covered the general
   receipts alone) and its hot bloom joins the import's, before xe_pipe.tl's seal reads both.

A FIN that reaches Z before it read the block's HOT is served as both (the HOT's payload stays until the next
block's post). Z dies with L; L halts (exit 91) when Z died or refused a block, rather than seal a receipts
root it does not have.

**Checks.** On all 15 of tests/node/xe_x3's inputs (txg, mix, memo, decoy, cut, t15, t15mix, cap, noacct, evt,
evf, evm, rpl, r3, r3mix) TL_XE=4's chain is byte for byte TL_XE=3's in both orders, so the full validator's
import of TL_XE=3's chain (all_ok=1) covers it; Z's transactions root equals the seal's on every block
(TL_XE4_TXR=1 halts otherwise); Z sealed every block with a hot segment (x4_blk); on mix the sealer 3 ms late on
every request (TL_XE4_LAG=3000, so FIN posts reach it before their HOTs) changes nothing, in both orders; the
canary TL_XE4_CANARY=1 (Z's first hot receipt one gas higher) changes the chain on txg and mix. Two bugs these
arms found on the way: a FIN posted before Z read its HOT (fixed: served as both), and a second FIN of one block
after a transactions root had replaced the hot receipts' values in xsl's inputs (fixed: Z keeps them and puts
them again).

**Measured** (bench box m4-metal-large FRA2, EPYC 9254, 4,060 MHz all-core on CPUs 0-7 by xe_box.sh gate;
scripts/engine/xe_box.sh run: txgen tip20 at 150k offered, bloat1gf, MEM_CAP=24G, TL_XE_SRC=1 TL_FULL_R3=1
TL_FULL_R3_W=4 TL_PAR=0 TL_WARM_BUILD=0 TL_BS_W=1 TL_RPC_HOLD=110000 TL_POOL_PENDING=120000). One bundle, `FULL_R3=1
STATE_FILES=xe` built from b288b04d (main b133375c, past 1812e072's r3 fix; this change's code but for the
one-time fork's accounting, x3_once_us), run with TL_XE=3 (b) and TL_XE=4 (t), interleaved w1 b1 t1 b2 t2 b3 t3
(w1, TL_XE=4, a warm-up, dropped). Landed tx/s from the node's P lines and L's CPU from psamp (loadprof
breakdown.py serial_us_tx), both over the busy phase; the split from the XP lines over blocks of 5,000+
transactions (~21.8k a block, ~172 blocks a run); every TL_XE=4 run's chain replayed by a STATE_FILES=full
validator with every root checked (xe_box.sh verify: all_ok on all three; t1's 560 blocks, t3's 572).

| arm | landed tx/s | L CPU us/tx | exec window | emit (of it receipts) | roots (of it r3's wait) | L waits for Z |
|---|---|---|---|---|---|---|
| TL_XE=3 b1 / b2 / b3 | 63,266 / 63,456 / 63,264 | 7.54 / 7.53 / 7.53 | 2.79 / 2.79 / 2.79 | 0.75 / 0.72 / 0.74 (0.30 / 0.28 / 0.29) | 1.14 / 1.18 / 1.15 (0.50 / 0.54 / 0.51) | - |
| **TL_XE=4 t1 / t2 / t3** | 64,193 / 63,692 / 64,238 | **6.66 / 6.70 / 6.69** | 2.54 / 2.71 / 2.55 | **0.46 / 0.42 / 0.49 (0.011 / 0.010 / 0.012)** | 1.17 / 1.38 / 1.16 (1.17 / 1.38 / 1.16) | 0.000 / 0.000 / 0.001 |

(us per landed transaction.) Medians: L's CPU 7.53 -> **6.69 us/tx (-0.84, -11%)**, emit 0.74 -> 0.46 (L's
receipts 0.29 -> 0.01), the exec window 2.79 -> 2.55. The receipts root (~0.64 us/tx on L under TL_XE=3) left the
roots; L now reaches r3's root that much sooner and waits for it instead (0.51 -> 1.17): r3's workers, not L,
are the exec window's critical path, and the roots stage's deferred root is what turns that wait into
throughput. Landed tx/s moves within 1.5% (intake bounds this configuration). Z: 0.39-0.41 us of wall a
transaction per block (0.61 us of CPU, 0.04 of a core, 336-341 MB resident); L never waits for it (its FIN goes
before the block's roots). At ~105k landed (docs/REAL_STATE.md "xe leader at ~105k", 068a535e's profile) the two
items stage 1 removes are L's receipts root, 0.69 us/tx, and its receipts, 0.14.

The box found one bug the builder could not: x4_leave's early FIN never fired (xe_hot_put spends x3_arm before
xe_leave), so with general transactions in every block (~21 here) L waited 0.40 us/tx for Z, whose FIN came only
after the roots (a bundle at 66545145, also past 1812e072); x4_leave now keys on x3_jset. Runs on bundles older
than 1812e072 are not reported.

Hand (shared 5-vCPU, direction only; the builder XE_PIPE=1, 48,000 txgen-like transfers, 55% transferWithMemo,
4,000 senders holding only storage, blocks of 4,000, three interleaved rounds of one binary, before the fork's
hygiene): L's receipts per hot transaction (x3_rcpt_ns) 515-648 -> 33-36 ns, the roots (root_tx_s) 3.6-4.3 ->
3.0-3.2 us/tx, Z 1.6 us a receipt, L's wait for Z 14-20 us over the run's 12 blocks.

## 7. Stage interface (TL_XE=4)

Code: src-tl/xe/xe_stage.tl (prefix xsg_; checked, no @trusted; linked in every STATE_FILES=xe build, used by no
stage yet). Owners (2026-11-30): SCHED the framework and the emit/keys stage, ROOTS the roots stage (deferred
root first), ADMIT the seal + finalize stage (receipts, the RPC's store with ALLOC, logs); each builds its stage
behind TL_XE=4 against this interface. The leader L orders each block and runs the kernel with x3's
per-candidate bookkeeping (~0.2-0.4 us/tx); everything else is a stage.

**What L publishes per block.** One shared region, mapped by L before any fork (xsg_open; a stage process
inherits it): a control page and XSG_NB = 8 block slots. Block epoch E (L numbers every block it posts 1, 2, ...;
a re-proposal or a block on another parent gets a new epoch) uses slot E % 8:

| field | what |
|---|---|
| header | epoch, phase bits, block number, the parent's epoch (0: the committed head), n and h (the hot segment is positions 0 .. h - 1), timestamp, base fee, gas limit, gas used, fork, coinbase, parent digest, the digest once sealed |
| refs | n u32 refs into admission's pool slab (XR records, XM_R_RECS): the block's order |
| result cells | n x 8 bytes: the kernel's status \| gas << 8 (0 where the kernel did not run the position) |
| write set | the range [ws_off, ws_off + ws_n) of xe_st.tl's shared ring (XM_R_WR: kid \| kind << 32 \| (nibble + 1) << 40, then the 32-byte value; old values in XM_R_WO): each key once, its final value for the block, kids resolved to hashed owner and slot in the key table (XM_R_KT, sealed by xk_hseal before the range is posted). r3's WSR records read such a range in place |
| outputs | one 1,536-byte area per stage, written by the stage's process 0: the roots stage's state root, the seal stage's digest, receipts root and transactions root, ... |

**Phases** (each a store of E into a control word after its payload, then a futex wake): POSTED (header, refs,
cells: xsg_post); the write set's watermark (ws_fin: entries [ws_off, ws_off + ws_fin) are final, so a streaming
stage such as r3 takes them while the block runs: xsg_ws; the expiring nonce's keys are final when the kernel
ends); CLOSED (ws_n final: the block's last write is in, r3's "close N": xsg_close); SEALED (L kept it as a
candidate, its digest in the header: xsg_sealed) or DROPPED (abandoned: xsg_drop(E, to): every stage undoes what
it applied of the epochs past to, from the write set's old values, last first; r3 needs nothing more than the old
values streamed again, its tries being canonical).

**Handoff and completion.** Every word has one writer: L the control words and the slots' headers, refs and
cells; stage process (k, p) its own 128-byte line (done epoch, error, pid, asleep flag) and, for p = 0, stage k's
output area. A stage process takes epochs in order (xsg_next sleeps on the posted word between blocks), writes
its outputs, then its done word (xsg_done). L and later stages read results once every process of the stage is
done with E (xsg_done_all, xsg_wait_done): the seal stage waits so for the roots stage's root of E (the sink for
root N) while L goes on to E + 1. The rings of xe_ring.tl (xq_) carry anything a stage streams to another inside
a block; the block-level handoff is this region.

**Key-hash split.** A stage that needs more than a core runs np <= 16 processes; key kid belongs to process
((kid & 15) * np) >> 4 (xsg_part), r3's worker partition (kid & 15 is a slot kid's hashed-slot nibble, xe_st.tl's
kid classes), so process p of a stage with np = R processes holds r3 worker p's keys. Writes commute per key:
a key appears once per block with its final value, so a process applies its keys of a block in any order; per-key
order across blocks holds because each process applies blocks in epoch order.

**Ordering and back-pressure.** Stages run pipelined against each other and against L. Before posting E, L
needs its slot free: every process of every running stage done with E - 8, or that epoch dropped
(xsg_wait_free: a spin, then sleeps on the posted word with a 1 ms timeout). A lagging stage therefore holds L
back by at most 7 blocks; no stage's work is ever skipped to catch up.

**Failure.** Stage processes are forked with PDEATHSIG and die with L. A wait of L's that finds a registered
stage process gone (xsg_alive: xo_wait4) halts L (exit 92): a block's stage work is never skipped silently.

**ROOTS' four requirements** map onto it: the block's final writes as kids into xe's key table and a write-set
range {ws_off, ws_n} (the slot's header; streamed early through ws_fin), a close-N point (CLOSED), a sink for
root N the seal stage waits on while L goes on (the roots stage's output area and done words), and a drop/undo
signal for an abandoned candidate (DROPPED, with the epoch to roll back to).

What the interface does not cover yet: the stages' own processes and pinning (xe_topo.tl's xn_ roles, one per
stage process, fork once at startup), and how the emit/keys stage gets the write set out of the kernel (today
x3 writes into store/state.tl directly; the emit stage is the next build).

## 8. Who owns store/state.tl (decided for the emit/keys stage)

**Decision.** store/state.tl keeps one writer in one process, and that owner leaves L in steps; the hot keys
first stop needing it on L's hot path.

1. **Now (stage 2, built): the ring and seen table exact in xe's arenas.** Under TL_XE=4, once every ring slot
   has been held in the current epoch (x3_hln reaches 3,000,000), every live seen entry has a cell: a live entry
   belongs to the hash some slot last inserted; when that slot was held (read, its hash's seen value read and a
   cell put when nonzero; or written by the kernel or x3_ring_sync, which put the inserted hash's cell) the entry
   got its cell, and after that it changes only by an insert (a cell put or renamed) or an eviction (the cell
   deleted). So x3_ring_need's three reads a transaction (its slot, the evicted hash's seen entry, its own seen
   entry) answer nothing new and are skipped (xe_x4.tl x4_covered, x4_ring_skip): a held slot holds the node's
   hash, and a hash with no cell has seen value 0. The in-memory node loads the whole ring once, at TL_XE=4's
   first hot segment (x3_ring_sync over it, oldest first; 1.64-1.67 s on the bench box, counted in x3_once_us, a
   one-time cost kept out of the per-transaction cost the selection learns); over disk3 (xn_pf_on) the reads stay
   on demand until the ring has come round. A drop (a new epoch) falls back to the on-demand reads until every
   slot is held again, and x3 drops at any hot segment whose parent is not the last block it sealed with one (a
   block with no hot segment, an empty one among them, a block another validator built, a fork switch), so the
   gain holds for a validator that keeps leading with hot blocks, as the lone validator below; a multi-validator
   node needs x3 to carry its arenas across those blocks first. state.tl still takes the hot segment's writes
   from L, so the general segment, the RPC, the overlays and finalize read it as before. Measured below: L's CPU
   6.68 -> 6.33 us/tx at TL_XE=4.
2. **Next (stage 3): the write set out of L.** The hot segment's final values go out as xe_st.tl write-set
   entries (kid, kind, value, old value) through the stage region (xsg_post, xsg_ws, xsg_close); r3 takes the
   same ranges (WSR, the roots stage), so the hot keys' r3 stream and their keys leave L (x3_r3s_us 0.12 us/tx and
   x3_keys 0.40 us a hot transaction with stage 2, below; 0.08 and 0.15 in the ~105k profile, docs/REAL_STATE.md
   "xe leader at ~105k"): a seen key's trie
   key comes from the front worker's keccak batch beside XR_SEEN, its kid from admission (XR_SEEN_KID, reserved
   in the record), the ring slots' 3,000,000 kids are interned once.
3. **Then (stage 4): the state owner S**, one process that owns store/state.tl and everything that reads or
   writes it: it applies each block's write set (today's emit: 0.60 us a hot transaction with stage 2, 0.44 us/tx
   in the ~105k profile), runs the general segment after it (sequential order: the hot segment, then the
   general), keeps the overlays (the proposal's open at its parent, the seal's ovl_seal and the return to the
   committed head: 0.11, 0.19 and 0.32 us/tx in the ~105k profile),
   answers the RPC's state reads and does finalize's commit (0.17). L then never touches state.tl on the hot
   path. S is one process (its writes are not split by key hash: np = 1) until state.tl's slot slab is shared
   and its records preallocated per kid; the stage interface carries np > 1 for that.

**Stage 2 measured** (a lone validator, tip20's hot shape; bench box m4-metal-large AMS, EPYC 9254, 4,059-4,064 MHz
all-core on CPUs 0-7 by xe_box.sh gate, before each set and after the second; scripts/engine/xe_box.sh run: txgen
tip20 at 150k offered, bloat1gf, MEM_CAP=24G, TL_XE_SRC=1 TL_RPCW=8 TL_FULL_R3=1 TL_FULL_R3_W=4 TL_PAR=0
TL_WARM_BUILD=0 TL_BS_W=1 TL_RPC_HOLD=110000 TL_POOL_PENDING=120000, admission in its own process, the default
since 29a20b37). Two sets, each interleaved. Set 1: one `FULL_R3=1 STATE_FILES=xe` bundle built from 4b39d946 (this
change on main 29a20b37), TL_XE=3 (b) against TL_XE=4 (t), w1 b1 t1 b2 t2 b3 t3 (w1, TL_XE=4, a warm-up, dropped);
every t run's chain replayed by a STATE_FILES=full validator with every root checked (xe_box.sh verify: all_ok on
all three). Set 2: TL_XE=4 from two bundles, stage 1 alone (a: built from main 29a20b37) against stages 1 and 2 (h:
built from 4b39d946), a1 h1 a2 h2 a3 h3. Landed tx/s from the node's P lines and L's CPU from psamp (loadprof
breakdown.py serial_us_tx), both over the busy phase; the rest from the XP lines over blocks of 5,000+
transactions: the ring and seen reads (x3_rfill_us) per landed transaction, fill (those reads included), keys and
emit (x3_fill_ns, x3_k_ns, x3_emit_ns) in us per hot transaction, and the blocks at the 8 MiB byte cap (31,890
tip20 transactions).

| arm | landed tx/s | L CPU us/tx | ring/seen reads | fill | keys | emit | byte-full blocks |
|---|---|---|---|---|---|---|---|
| TL_XE=3 b1 / b2 / b3 | 108,477 / 107,844 / 108,731 | 7.62 / 7.65 / 7.61 | 0.41 / 0.43 / 0.43 | 0.84 / 0.87 / 0.87 | 0.33 / 0.33 / 0.34 | 0.77 / 0.77 / 0.77 | 0 / 1 / 11 of 246 / 245 / 247 |
| TL_XE=4 t1 / t2 / t3 | 109,602 / 99,329 / 99,111 | 6.71 / 6.19 / 6.39 | 0.001 / 0.001 / 0.001 | 0.44 / 0.45 / 0.44 | 0.40 / 0.42 / 0.40 | 0.59 / 0.58 / 0.59 | 0 / 138 / 93 of 248 / 207 / 212 |
| TL_XE=4, stage 1 a1 / a2 / a3 | 109,152 / 109,688 / 109,312 | 6.66 / 6.68 / 6.69 | 0.42 / 0.41 / 0.43 | 0.86 / 0.85 / 0.87 | 0.34 / 0.34 / 0.34 | 0.56 / 0.52 / 0.55 | 0 / 3 / 0 of 247 / 249 / 247 |
| **TL_XE=4, stages 1 and 2 h1 / h2 / h3** | 105,514 / 115,356 / 116,666 | **6.48 / 6.33 / 6.21** | **0.001 / 0.001 / 0.001** | 0.44 / 0.43 / 0.44 | 0.40 / 0.40 / 0.40 | 0.61 / 0.62 / 0.60 | 49 / 77 / 111 of 232 / 250 / 247 |

Medians of set 2: L's CPU 6.68 -> **6.33 us/tx (-0.35, -5%)**, landed 109,312 -> 115,356 tx/s (+5.5%; h1 105.5k,
with the byte-full blocks below). The reads leave L (0.42 -> 0.001 us/tx), and two items take back part of them:
keys +0.06 (x3_keys now hashes the slots' and evicted hashes' keys, which the reads used to) and emit +0.06 (its
writes to the slots' and seen entries' records miss the cache lines the reads had brought in). Set 1, both stages
against TL_XE=3 (b against t medians): 7.62 -> 6.39 us/tx (-1.23, -16%). Z (the sealer, section 6): 0.53-0.65 us
of CPU a transaction in the TL_XE=4 runs.

With stage 2, landed tx/s stops following L. The proposer keeps a 400 ms cadence (VG_BLOCK_MS; node/val_glue.tl
vg_pace_wait): a block is due 400 ms after its parent's timestamp, less the last build's time, of which at most
200 ms counts, so a proposer that builds slower than 200 ms never waits and one that builds faster waits out the
rest (docs/EXEC_ENGINE.md "The block's byte cap and cadence"). With stage 2, L builds a block at the byte cap in
under 200 ms: in five of the six runs with stage 2 (all but t1), 21-67% of the busy blocks are byte-full, and the
proposals after them waited 92-194 ms on average. TL_XE=3 and stage 1 alone stay under the cap and build back to
back. Landed tx/s then follows that wait (t2, t3: 175-194 ms, 99k; h2, h3: 92-94 ms, 115-117k) rather than L's
CPU: on this shape the cadence and the byte cap, not L, now bound throughput.

What each consumer needs, with S: the general segment runs in S after the block's write set (it reads the hot
keys the block's hot segment wrote); RPC state reads are S's, at its applied block ("latest" behind the tip by
at most the pipeline's depth); finalize is S's ovl_commit and the write set's range release; forks are S's
overlays, with xe's arenas undone from the write set's old values (until then, x3's drop and refill); restarts
are S replaying the block store, then xe loading its arenas (the ring and seen table in one x3_ring_sync pass).

Rejected: (a) emit processes writing disjoint key partitions of a shared state.tl: its record allocator, slot
table, journal, dirty lists and overlay positioning are process-private and single-writer; a hot write outside
the journal leaves the overlays and the committed-head positioning (every proposal opens at its parent and
returns to the head) wrong, and every transaction's new seen record needs the allocator. (b) L keeps state.tl
while emit feeds r3 and a shared hot-key store: every state.tl reader of a hot key (the general segment's
exec and its nonce lane, the RPC, proofs, memory images) needs a redirect, and store/state_r3.tl's catch-up
for proofs would find r3's root and the tries apart (exit 76). (c) state.tl's writes batched on L: still L's
CPU.
