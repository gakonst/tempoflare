# Admission sharded by sender (W2, design, 2026-11-27)

Status: design, not built. Owner: W2 (node/spv.tl, val_rpc.tl except vr_hold_tick, rpc_pool.tl,
adm_fast.tl, rpc_state_disk3.tl, state_disk3_pfb.tl's d3pf_admit*). W4 owns the front workers
(rpc_fw.tl, rfr_*) and selection. W1 owns store/v3_rt.tl and state_disk3*.tl.

## Why

Measured on m4-metal-large FRA, EPYC 9254 at 4.15 GHz, shipped bundle (non-pipelined, TL_D3_STX=1),
bloat10gf, 4 txgen pipes (docs/engine/disk3_profile.md method):

| Load | Offered cold | Included cold / warm | Mempool process busy |
|---|---|---|---|
| 150k, --max-pending 0 | 25,439 | 24,249 / 24,685 | 72-92% |
| 150k, TL_RPC_HOLD=0 | 31,212 | 28,486 / 28,533 | 100-112% |

The RPC hold caps today's rate: it is held 28% of the time. W4 is fixing vr_hold_tick. With the hold
off, the next cap is the single mempool process at about 29k.

The mempool process's CPU at saturation (perf, 30 s):

| Work | Share |
|---|---|
| state reads through the v2 view (d3r_cslot -> sd2r_slot: record-table misses) | 22.7% |
| admission prefetch (d3pf_aflush: key derivation, side table) | 23.2% |
| keccak | 12.4% |
| v2 view advance after stager adoptions (union rebuild, index reload) | 10.8% |
| pool maintenance per committed block (spv_take_block -> rpc_after_block) | 10.0% |
| decode | ~5% |

## Design

- **Dispatch.** The mempool process becomes the dispatcher.
  - For each front-worker ring entry, in ring order, it reads the recovered sender (flag bit 1, the
    sender at +48) and queues the entry's index to shard hash(sender) % K.
  - Shards answer in place (+72...), since the ring is shared and mapped before the forks.
  - The dispatcher advances the worker's done word (+64) over contiguously answered entries only, so
    the worker side and per-connection answer order are unchanged.
  - An entry with no recovered sender goes to shard 0. It recovers the sender and forwards the entry
    to the owning shard if that is another one (a queue per producer).
  - Gossip and devp2p transactions take the same path.
- **Shards.** There are K processes forked from the mempool process after its front workers. Each
  keeps its own pool (rpc_pool.tl) for its senders, so a sender's nonce order stays in one process.
  Each posts to its own ready ring; spv_pump in the consensus process drains the K rings round-robin
  (the one merge point).
- **Caps.** The pool caps (50k) and the hold count are split over the shards and summed in shared
  words.
- **Committed state.** Every shard reads the record table through v3_rt's forked-reader protocol, as
  the mempool process does now, with its own private overlay for pending blocks.
- **Per-block maintenance.** The consensus process already knows each included transaction's hash and
  sender. It posts (hash, sender) per committed block, and the dispatcher splits that list per shard.
  No shard decodes or hashes the block again; today rpc_after_block does both.
- **Record-table misses (the 22.7% + 10.8%).** This is the lead's point: K shards must not each keep a
  v2 view and pay its advance. Options:
  1. One miss server, the dispatcher: it holds the only v2 view and answers shards' misses through a
     shared request ring, batched per shard admission slice. Shards hold no v2 view.
  2. Misses resolved ahead into the record table or its side table (W1's v3p side table, which
     admission's prefetch already fills): a shard's miss becomes a side-table hit.
  - Option 2 removes the v2 view from admission altogether but needs W1. Option 1 is local to W2.
    The plan is to start with 1, measure the miss rate per shard, and take 2 with W1 if it is high.
- **Other RPC reads** (nonce "pending", getTransactionByHash on pooled transactions, txpool_*) go to
  the sender's shard, or to every shard for a hash, through the dispatcher.

## A/B

K = 1 (today) against K = 2 and 4, load.sh at 50k and 150k offered, TL_RPC_HOLD=0 on both arms until
W4's hold fix lands, N=3 interleaved.
