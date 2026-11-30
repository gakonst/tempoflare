# Short-id block parts (design for 1M tx/s)

W6, 2026-11-30. Status: design, no code yet. docs/ENGINE.md section 10.6 budgets block parts at 8-16 B
per transaction per peer at 1M tx/s. Today a block costs ~205 B per transaction per peer.

Block parts (net/bparts.tl, sent and received by node/val_glue.tl's vg_bp_* section) carry a view's
block from its leader to the other tempolang validators, the followers, on channel 6 while the leader
builds it. Each part is one channel 6 message: a 27-byte header (tag 0xfb, version 1, flags, then
epoch, view and the part's index as u64 LE); part 0 adds the env record (parent, number, timestamp,
gas limit, base fee, fee recipient, extra data); every part then carries a batch of transactions in
execution order, each a u64 length and its raw EIP-2718 bytes; the final part ends with the block
header's digest and the stream's transaction count. This note specifies version 2 (v2; today's is
v1): each transaction travels as an 8-byte short id (the first 8 bytes of its hash), and its
bytes travel only when the receiver may not hold it. It also covers how a receiver resolves the ids,
fetches the transactions it lacks and falls back, and how v2 fits streaming, the next-view slots, the
sender process and streamed verify. Measured numbers give their run and commit; everything marked
*(est.)* is an estimate.

## 1. Why

TL_NETPROF on AWS run 46317721478 (4 x c6id.8xlarge, us-east-1, tempolang a6b29f5c on disk3, tip20,
26,780 included tx/s; `python3 scripts/netbench/netprof.py <run dir>`) gives the bytes each validator
receives per included transaction in txgen's window, both phases, all four validators:

- channel 3 (blocks: tempo's broadcaster carries the whole RLP block): 195.6-215.0 B;
- channel 6 (gossip; TL_BP was off, so no parts): 219.8-226.1 B.

Every transaction reaches every validator twice: once by gossip, which every validator sends always
(TL_GOSSIP_DEEP=0, the harness default, docs/engine/netbench_gap.md), and once inside the block. A
block part names transactions that the receiver almost always already holds. The cost of shipping them
whole, at ~205 B per transaction per peer copy and 400 ms blocks (leader egress is the per-peer rate
times 3 or 9 peers):

| Rate | Per peer | Leader egress, 4 / 10 validators | Block |
|---|---|---|---|
| 100k tx/s | 164 Mbps | 0.49 / 1.48 Gbps | 40k txs, 8.2 MB |
| 300k tx/s | 492 Mbps | 1.48 / 4.43 Gbps | 120k txs, 24.6 MB |
| 1M tx/s | 1.64 Gbps | 4.92 / 14.8 Gbps | 400k txs, 82 MB |

At 2 Gbps per peer an 82 MB block takes ~330 ms to send, nearly the whole block interval. The
connection cipher (ChaCha20-Poly1305, sealing every message to a peer and opening every one from it)
costs ~0.19 µs per transaction per copy on each side (~1.1 GB/s per core, docs/ARCHITECTURE.md). The
1M tx/s model of ENGINE.md section 10 wants 8-16 B per transaction (64-128 Mbps per peer) and at most 0.2 µs/tx on the consensus
thread for all networking (ENGINE.md 10.1). Gossip's ~226 B is not part of this note: it is how the
transactions reach the pools in the first place.

## 2. The v2 part

v2 keeps v1's tag (0xfb), its 27-byte header, its stream rules (net/bparts.tl bp_seq: one leader,
parts in order, two slots, timeouts) and its batches (BP_TXS = 2048 transactions). The header's
version byte is 2. Only the transaction encoding changes, and the final part also carries the block
header's RLP, not only its digest.

**The id: the first 8 bytes of the transaction hash, unsalted.** Reasons:

- *It already exists.* The builder's mempool keys both of its tables by exactly these 8 bytes
  (node/mempool.tl: mp_h64 per entry, and the live-entry table mp_ix). mp_ix's home slot is keyed
SipHash-1-3 (mp_hk, random per node), so chosen hashes
  can't pile onto one probe chain, and mp_find compares the full hash, so two entries can share an id.
  The leader writes an id it already holds. The receiver needs one keyed table lookup, with no per-block work
  over the pool.
- *Collision odds are negligible.* For a block of k transactions and a pool of N, the expected number of
  block transactions whose id also matches another pool entry is k·N / 2^64:

  | Block k | Pool N = 131,072 (MP_N) | N = 1M | N = 4M | N = 10M |
  |---|---|---|---|---|
  | 40k | 2.8e-10 | 2.2e-9 | 8.7e-9 | 2.2e-8 |
  | 400k | 2.8e-9 | 2.2e-8 | 8.7e-8 | 2.2e-7 |

  At 1M tx/s (400k blocks, a 4M pool, 78.8M blocks a year) that is ~7 ambiguous ids a year. Each one
  costs a single fetch. Two equal ids inside one 400k block: 4.3e-9 per block. With 6-byte ids the
  4M-pool case is 5.7e-3 per block, a fetch every ~70 s, which costs more than the 16 Mbps per peer
  the 2 bytes save.
- *Constructed collisions.* Ids are unsalted, so transactions can be built to share an id: a
  birthday search over 8 bytes takes ~2^32 hashes of validly signed transactions per pair, roughly
  30 core-hours at ~25 µs a signature *(est.)*, and both must pay fees to enter a pool. The design
  never resolves an id to a guess (section 3): an id with two pool candidates, or none, is fetched,
  and the rebuilt block must match the header's transactions root before it is used, else the full
  block is used. So each constructed pair that reaches a pool costs at most one fetched position, a
  few hundred bytes and one round trip that overlaps the stream, and is gone once included. Even at
  one such pair in every block, a receiver resolves 399,999 of 400,000 ids locally.
- *A per-block salt, as BIP 152 does.* With a fully salted id (SipHash-2-4 of the hash under a key
  the block's part 0 carries), the receiver can't look an id up without the salted id of every
  candidate, and it can't tell which pool entries the block holds before resolving it. So it must
  re-key the whole pool for every block: at 4M entries and ~15-20 ns each, 60-80 ms of CPU per 400 ms
  block plus a second 128 MB table *(est.)*, none of it before part 0. Computing keys only for the
  block's own ids is not possible with a fully salted id, since those ids are the salted values.
  The cost is real for that form. A hybrid avoids it: keep the unsalted 8-byte prefix as the lookup
  key and add a 2-byte salted tag (SipHash-2-4 of the full hash under the block's key, truncated).
  The receiver finds candidates through the existing index and computes the tag only for them,
  about one SipHash per block entry: ~8 ms of one core per 400k block, spread over the stream
  *(est.)*. A constructed pair then differs in its tag with probability 1 - 2^-16 and resolves
  locally, and the tag can't be targeted in advance because the key comes with part 0. It costs
  2 B/tx (10 instead of 8). Id kind 0 (prefix only) is the default. Id kind 1 (prefix + salted tag)
  is reserved in the wire format and turned on if the ambiguous-id counter (bp2 amb) shows
  constructed pairs at a rate that costs more than 2 B/tx.

**Full entries.** A part mixes id entries and full entries, marked by a bitmap (one bit per entry,
256 B per 2048-transaction part). A full entry is a u64 length and the raw bytes, v1's record, so the
receiver copies it into the verifier's record stream as it is. The leader sends a transaction full
when either of these holds:

1. its id is ambiguous in the leader's own pool (mp_ix_put compares mp_h64 along the probe chain it
   already walks on insert, and marks both entries on a match);
2. the leader can't show the peer has it: the transaction came from the leader's own RPC and the
   gossip carrying it was not yet framed for that peer. The part builder flushes the gossip batch
   (vg_gb_flush) before framing each part, as vg_st_send does before a streamed selection. Gossip and
   parts share the per-peer channel 6 connection, so an own-RPC transaction's gossip arrives before
   the part that names it. Only what the RPC pool has not yet handed to gossip is left. That needs a
   "gossiped" bit per mempool entry; until it exists, an age rule (TL_BP2_FRESH_MS, ~20 ms *(est.)*)
   stands in.

A transaction from a third validator q goes as an id. q sent its own copy to the receiver p when it
sent the leader's, and the part naming it travels q to leader to p, a longer path than q to p. So the
copy is usually there first; the rest are the misses of section 3. The streamed selection's rule
(VG_ST_FRESH_MS: bytes for anything younger than 2 s) is not used. From txgen's send to the block
that includes it, a transaction takes ~1.9 s at p50 on
AWS (netbench_gap.md, the TL_GOSSIP_DEEP=0 rows), so that rule would send most of every block full
*(est.)*.

**Negotiation.** A v1 receiver reads version 2 as BP_E_TAG. That drops the message, or aborts an open
stream from the same peer, which is harmless when the peer never streamed to it. So every v2 node
sends one HELLO to each channel 6 peer right after the connection's handshake, before any part. A v1
node drops it. A v2 node marks the peer v2 until the connection drops. The leader sends v2 parts to
peers marked v2 and v1 parts to the rest. The v2 encoding is the same for every v2 peer, so each
version is framed once. Rust tempo and zempo register no channel 6 and see none of this.

### Wire layout

    every v2 message: tag 0xfb (u8), version 2 (u8), flags (u8), epoch, view, index (u64 LE)  27 B
      flags: 1 FINAL, 2 ABORT (as v1); 4 HELLO, 8 REQ, 16 RSP (each alone)
    data part (no HELLO/REQ/RSP flag; index 0 first carries v1's env record and extra data):
      k        u64 LE   entries, <= BP_TXS
      idkind   u8       0: first 8 bytes of the transaction hash; 1: those 8 bytes + a 2-byte
                        SipHash-2-4 tag of the hash under the stream's key (others reserved)
      key      16 B     id kind 1 only, part 0 only: the stream's SipHash key
      bitmap   ceil(k / 8) B, bit i set: entry i is full
      ids      8 B per id entry, in entry order
      fulls    per full entry, in entry order: length u64 LE (>= 1), raw EIP-2718 bytes
      FINAL adds: header length u64 LE, the header's RLP, header digest (32), stream total (u64 LE)
    ABORT: the 27 bytes alone (as v1)
    HELLO (index 0): versions u8 (bit 0: v1, bit 1: v2), id kinds u8 (bit 0: kind 0)
    REQ  (index = the part): m u64 LE, then m positions u16 LE within the part, ascending
    RSP  (index = the part): m u64 LE, then per position: u16 LE, length u64 LE (0: not held), bytes

## 3. Receiver

**Where.** The ids resolve in the mempool process (node/spv.tl, TL_SPLITVAL=1), not on the consensus
thread. That process already reads every gossip and RPC transaction (intake, sender recovery,
admission). It keeps a *seen index*: a table keyed like mp_ix, over every transaction it read in the
last S seconds, admitted or refused, each cell the 8-byte key and a reference to the bytes and
recovered sender it keeps (gossip v2 batches carry the 20-byte sender). That is 16 B per cell at load
<= 0.5, 32 B per entry: 128 MB at S = 4 s of 1M tx/s *(est.)*. Entries leave after S seconds and only
once a finalized block included them, because a nullified view's transactions return as ids in the
next leader's stream. Where xe's intake owns admission (TL_XE_SRC=1, no mempool process), the same
index lives in src-tl/xe/xe_in.tl.

The consensus thread opens the part (~16 KB for 2048 ids; a v1 part carries up to 256 KB, BP_BYTES,
for ~1,250 transactions) and copies it into a ring
to the mempool process: ~1-2 µs per part, under 0.001 µs/tx *(est.)*. Resolving one id costs a keyed
home (~10 ns), one or two probes and a copy of the raw transaction into the verify ring: 0.1-0.25 µs/tx
on one core, less with the part's homes prefetched in a batch *(est.)*. That is 0.1-0.25 cores at 1M,
inside the network row's 1.5 parallel core-µs/tx.

**Misses.** An id with no match is a miss. An id with two or more matches (equal 8 bytes, different
hashes) counts as a miss too: the resolver never picks one of several candidates (with id kind 1, it
first drops candidates whose tag differs). The resolver keeps a part's misses pending for a grace period
(TL_BP2_GRACE_MS, ~2 × VG_GB_MS = 10 ms *(est.)*), during which gossip still in flight resolves them
as intake adds entries. Then it sends one REQ per part (part index and positions) to the stream's
leader. The leader answers from its own mempool: both views' transactions stay there until
finalization, and a speculative child's pool is the parent's at its fork. A position the leader
can't serve comes back with length 0. Requests for many parts are outstanding at once, so misses add
at most a grace period and one round trip after the block's last part, not one per part. With no
answer within TL_BP2_FETCH_MS (~4 × the RTT p99, at least 50 ms *(est.)*), or on a length 0, the
stream is aborted (a new reason, BP_R_FETCH) and the block comes the old way: channel 3's block, or,
once channel 3 stops going to v2 peers (section 6, step 5), a fetch on channel 2 from the resolver
that node_verify already asks for any block it lacks.

**Every rebuilt block is checked.** An id that resolves to the wrong transaction (the receiver lacks the block's
transaction but holds another with the same 8 bytes) is caught at the final part. The resolved list
must give the header's transactions root and the stream's count, and the header's RLP must hash to
the digest. The verifier already computes that root at the final part (W7's streamed verify, below).
A mismatch drops the stream's result and falls back. It is counted (bp2 mism) and is never a verdict
of invalid.

## 4. Streaming, next-view slots, the sender and streamed verify

- **Streaming during the build (TL_BP=1, node/pr_bp.tl).** v2 encodes the same batches pb_tick emits
  per executed batch. The ids are known at selection, so a later version could send them before
  execution and let followers resolve and prefetch during the leader's execution. v2 keeps v1's rule,
  where a part holds executed transactions, so a retry round (pb_again) or a cut stays as it is.
- **Next-view slots (25c02c54).** The resolver keeps miss lists and pending records per slot. REQ and
  RSP carry epoch, view and part index, so both sides map them to a slot. Neither the leader's pool
  nor the seen index drops view v's transactions while v + 1's stream arrives.
- **The sender process (TL_NSEND, branch wip/w6-ns-aws, docs/engine/sender.md there).** It seals and
  writes every peer's messages off the consensus thread, from a shared ring of framed messages, each
  with a mask of the peers it goes to. v2 needs one entry per version per part. Rule 2 of section 2
  (a peer gets an own-RPC transaction's gossip before the part naming it) needs each peer's entries
  written in ring order. The sender does that, and a peer whose queue overflows only gets misses.
  The resolver hands its REQs to the consensus thread, the ring's one producer, as one record per
  part with misses.
- **Streamed verify (W7's TL_SX, vt_sx_*, parked on wip/w7-sx-code at 862dba57).** A child
  process forked at part 0 executes the block while its parts arrive; it consumes v1 records in execution order from a shared ring. v2 keeps that seam: the resolver writes
  each resolved record there, publishing a record only once every record before it is published. Each
  resolved entry brings its recovered sender as the hint, so the child recovers only fetched
  transactions. In step 5 the child's result is adopted against the final part's header instead of
  an equal channel 3 block (vgb_bp_same).

## 5. Expected cost

Per transaction per peer: 8 B id + 1 bit + ~0.03 B of part header and AEAD framing per 2048, plus
~209 B for each full entry and ~211 B for each fetched one (2 B request, 209 B answer):

    B/tx ~ 8.2 + 209 f + 211 m     (f: full share, m: miss share)

With f + m <= 0.5%, B/tx is ~9.2 (74 Mbps per peer at 1M). The 16 B ceiling allows f + m <= 3.7%, so
the pool must hit >= 96% for bytes. Fresh entries under rule 2 should be well under 1%, and an AWS
measurement decides m *(est.)*. CPU *(est.)*:

- **Leader:** an 8-byte write and a flag test per transaction (~5-10 ns) instead of v1's ~205-byte
  copy. Sealing for 9 peers falls from ~1.7 cores at 1M to under 0.1.
- **Consensus thread on a follower:** opening and forwarding parts, ~0.01 µs/tx. Today's run spends
  0.34 µs/tx opening (seal 0.40) on ~430 B/tx of both channels, so once step 5 stops channel 3's block,
  ~0.3 µs/tx of cipher leaves it.
- **Mempool process on a follower:** resolving, 0.1-0.25 µs/tx; misses cost the child a recovery each.

## 6. Measure first, then roll out

1. **Measure, counters only.** On TL_BP=1 AWS runs (uncapped, both phase orders), for each received
   block: the share of its transactions that the receiver's mempool and the mempool process held when
   each part arrived, split by origin (the leader's RPC, a third validator) and by age at the leader;
   the ambiguous ids; the would-be v2 bytes. That gives f and m before any wire change. Also a
   hosted-Hand microbenchmark of the lookup (indicative only).
2. **Codec.** bparts.tl's v2 encoding and decoding, with tests: round trips, bitmap edges, every
   malformed case, and a v1 receiver dropping v2 messages without touching another peer's stream.
3. **Behind TL_BP_V=2 (default 1).** HELLO, per-peer versions, the seen index, REQ/RSP, falling back to
   the channel 3 block, which is still sent. Gates: tests/node/tlnet bp, net_bparts, val_full, and
   mixnet, where Rust tempo and zempo get no channel 6 and stay untouched.
4. **AWS A/B (the W6 lead's dispatch).** v1 vs v2: part bytes per transaction (~205 down to <= 16),
   full share, misses, fetches, timeouts, rx3 p0_us/fin_us, included tx/s.
5. **Channel 3 off for v2 peers (TL_BP_CH3=0).** The final part's header lets a v2 follower build the
   block itself, and the broadcast skips v2 peers (tempo, zempo and v1 peers keep it). Gates: every
   run's chain verified (scripts/engine/xe_box.sh verify), mixnet, then an AWS A/B on channel 3 bytes
   and consensus-thread cipher time.
6. Default on once steps 4 and 5 pass.
