# xe TL_XE=3: the pipeline's hot segment on the kernel

Status: built, Nov 29 2026. Code: src-tl/xe/xe_x3.tl (prefix x3_), its seams
in src-tl/xe/xe_pipe.tl (xpp_exec_once's switch point, xe_exec_run,
xg_propose), node/import.tl (xe_block_begin's result, the import's first
receipt index, and xe_hot_base; src-tl/xe/xe_none.tl's stubs elsewhere), src-tl/xe/xe_nst.tl (the journal: xn_jn, xn_jmark,
xn_jent, xn_jval, xn_jacct; the prefetch seam: xn_pf_on, xn_pf, xn_pf_acct,
xn_pf_flush; xe_nst_d3.tl's over disk3) and src-tl/xe/xe_fe.tl (xfe_okft: a 0x76 naming no fee token
walked as hot). Test: tests/node/xe_x3/run.sh (scripts/test.sh, groups xe
and val_full).

## What runs

TL_XE=3 in a STATE_FILES=xe build (the validator through xe_glue.tl, the
offline builder with XE_PIPE=1) changes only xe's pipeline (docs/engine/
xe_intake.md section 3.1). TL_XE unset is unchanged; TL_XE=1 is X-M1's hook
inside the import (docs/engine/xe_m1.md), unchanged; in TL_XE=3 X-M1's hook
is off (xe_nb.tl xe_block_begin).

A block is [hot segment][general segment] (docs/engine/xe_parallel.md). The
builder orders it so: every transaction the kernel runs goes first, in
selection order, then the rest in selection order (x3_order). That is a
valid order for any block the builder makes: a hot transaction is an
expiring-nonce one whose fee payer is its sender, so no per-sender nonce
sequence ties it to the others, and the general transactions keep their
relative order. TL_XE3_ARRIVAL=1 keeps the selection's order instead: the
hot segment is then its leading run (the differential against TL_XE unset).
Per proposal, on the leader, after selection:

1. **Records** (x3_prep, x3_walk, XE_KB at a time). The pipeline's records
   (xe_src.tl's slab; the v0 feed fills only the hash, length, gas limit and
   a sender when the node already has one) are completed once per hardfork
   as admission would: one walk of the raw bytes (xe_fe.tl xfe_t76: the hot
   shape, transfer or transferWithMemo, the fee token pathUSD or none, in
   which case the call's token pays, as X-M1's), the senders missing
   (keccak256_many of the signing payloads, one batched recovery), the replay
   hashes and seen keys (keccak256_many), account indexes and token columns
   (xe_idx.tl). The mark (beside the slab, one cell a ref
   tagged with the arrival's XR_POS and hash: x3 writes nothing into the
   record's last word, XR_SEEN_KID) says done, hot or not, and why not.
   A record xe's own intake admitted (TL_XE_SRC=1: a ref of admission's
   pool, flags hot, sender and admitted, a transfer or transferWithMemo;
   x3_adm) is not walked or hashed again: its front worker walked it,
   recovered its sender and hashed its replay hash and seen key with the
   same keccaks; only its account indexes and token columns are x3's
   (admission's are its own index's, xe_aix.tl). Every position of the selection is
   prepared; the candidates are those whose records are hot and whose
   tokens' configs and fee side read this block (xe_nb.tl xe_tcfg, xe_fee:
   every block).
2. **Fill** (x3_acc, x3_bal, x3_utok). The kernel's arenas (xe_nb.tl xe_mm)
   are a cache of the node state: an account's facts (its flags byte),
   balance per token column and, for a transaction naming no fee token, its
   user_tokens entry being zero, are read from the node state on first touch
   and tagged with the fill epoch x3_ep (x3_ar: 128 bytes an account).
   Warm accounts cost nothing. The ring and seen table are filled on
   demand, per block, just before the kernel (x3_ring_need: the ring slots
   the candidates can write and the seen entries the kernel can look up
   without a cell; "The ring and the seen table" below), then kept by the
   kernel and x3_ring_sync. On a backend that batches its cold reads
   (xe_nst.tl's prefetch seam: xn_pf_on() 1), the fills read keys already
   fetched: before the candidates' fills one pass (x3_pf_block) queues every
   key this epoch's fills will read (each account's record and receive
   policy, its balance in each token it is used in, a sender's user_tokens
   entry; each account's once, X3_APF) with xn_pf / xn_pf_acct and issues
   them with one xn_pf_flush; x3_ring_need queues its keys in two rounds
   (the slots and the candidates' seen keys, then the seen keys of the
   hashes the slots held) and x3_ring_sync the general segment's slots
   4,096 at a time. Over the full state xn_pf_on() is 0 and no pass
   queues anything.
3. **Kernel**: xe_tx over the candidates in selection order (xe_batch's
   prefetches, on xe_mm). One that is not a plain success (XE_SLOW or an
   invalid one: nothing written; a revert, XE_REVERT, is taken back out of
   the arenas by x3_undo: the kernel's revert rows have not been compared
   with the generic path) goes to the general segment and the next runs (with
   TL_XE3_ARRIVAL=1 the segment ends there). A gas limit that no longer fits
   the block's non-shared gas ends the block (imp_execute1's gas cut): the hot
   segment so far is the block, the rest back to the queue's head. Then
   x3_order writes the refs as [hot][rest], and the segment's keys,
   keccak256_many: each position's ring slot key, the evicted hashes' seen
   keys, the trie keys of the records the writes make. xe_ser_block is not
   used: it runs a whole block on xe_par.tl's own state without stopping at a
   transaction it refuses.
4. **Emit** (xe_hot_put, from imp_execute1's xe_block_begin after exec_block_begin, before
   the general segment's first transaction): the hot segment's final values
   into the node state through xe_nst.tl, each key once (every balance cell
   the kernel wrote, the fee manager's balance and collected_fees per fee
   token paid in, the evicted seen entries zeroed, each seen entry and ring
   slot with its trie key, the ring pointer), then a new journal
   epoch (state_checkpoint: store/state.tl journals a record once an epoch,
   so a slot the segment wrote and the general segment writes again in the
   same epoch, exec's batched write-back at the block's end, would not show),
   then the receipts into the open receipts trie at keys 0..h-1 with
   cumulative gas and bloom (xe_nb.tl xe_take's tails, the lanes, the RPC's
   kept receipts). With r3 roots (TL_FULL_R3=1), while the writes go in
   (every TL_XE3_R3E_N writes, default 4,096: xe_x3.tl x3_r3_tick) and
   right after them, before the receipts, the segment's dirty records go to
   r3 at once (xe_nst.tl xn_root_early, store/state_r3.tl sr3_early: the
   root's stream, mid-block), so r3's workers apply and hash them during
   the rest of the writes, the receipts, the general segment and the
   receipts root rather than after the block's close; a record written
   again is marked and streamed again at the root, and a slot whose
   account is absent at that point stays dirty for the root to decide.
   Any point between two writes is safe (a write is whole when xn_wr
   returns). TL_XE3_NOR3E=1 streams at the root only, as before; a
   TL_XE3_R3E_N larger than the segment's writes streams once, after them. The import's own receipts start at h and its gas at the
   segment's: roots, receipts root, bloom and the seal stay the node's.
   (The nonce writes prefetch the slot-table cells their probes start at
   (xe_nst.tl xn_spf, store/state.tl bk_state_sprefetch: the big table's
   and the TL_NOCOW overlay's, 16 keys ahead; the records they name 8
   ahead), the balance writes their records (xn_hpf), and the new seen
   entries and ring slots take their trie keys in the write
   (bk_state_sstore_h); x3_ring_need's reads prefetch the same way, and
   x3_keys skips each ring slot key x3_ring_need already hashed (x3_rkp)
   and each evicted hash's seen key (x3_okp). Each ring slot keeps two
   record handles (x3_hdl, 16 bytes a slot, kept across epochs): its own
   record and the seen record of the hash it holds, from x3_ring_need's
   reads (xe_nst.tl xn_rdh) and emit's writes; emit's writes of the ring
   slot and the evicted seen entry, and later reads of them, offer them,
   so those writes find their records without a probe (a stale handle is
   checked and only slower, st_hint_slot). The slots and seen entries
   expected in the big table are prefetched there only (xn_spfb, not the
   TL_NOCOW overlay's cell); x3_ring_need reads the slots first, then looks
   for their hashes' cells, prefetched as each slot is read. Each of those
   loops also fetches, X3_PFK = 48 positions ahead, the line holding the
   key its table prefetch (X3_PFD = 32 ahead) hashes (x3_tsp's, a record's
   XR_SEEN), a handle's record whole ahead of a write (xe_nst.tl xn_hpfw),
   and the balance write-back an account's xi record 16 ahead. A ring slot
   with no handle yet (the first pass over the ring after a start) is
   offered a guessed record (x3_gslot, x3_gseen): records stay where they
   were made, so a ring loaded or written in order puts slot p + 1's
   record a fixed stride after slot p's and its hash's seen record at a
   fixed offset from it; once two strides (offsets) in a row agree the
   next one is offered, checked by st_hint_slot like any handle (a wrong
   guess costs the line it read, then the probe), and prefetched in place
   of the table cell. xn_guess_on() is 0 over disk3, whose handles are not
   records.)
5. **General**: xpp_exec_once assembles and executes the rest as today
   (build-mode imp_execute on just those refs; failed ones struck and the
   block executed again, writing the hot segment again each time).
6. **After** (x3_after, once the execution is final): first the block's
   senders by position for the RPC (x3_senders): the import ran the general
   segment alone, so its sender table (node/import.tl imp_senders, which
   vt_rx_save keeps beside the kept receipts and node/rpc.tl's store reads
   as each transaction's from and fee payer) holds the general senders at
   0..g-1; they move to h..h+g-1 and the hot records' senders (XR_SENDER)
   fill 0..h-1, only while the RPC keeps receipts (imp_keep). Then the
   cache follows the general segment and the block's end: the ring slots the general segment
   wrote, from the kernel's pointer to the node's, are read again (each
   slot's hash, held from here; the evicted one's cell gone when the cache
   held the slot; the new one's seen value), and each cached value whose record
   the block's journal shows written after the hot segment's writes is
   refreshed in place from that record (x3_inv; x3_rm_find maps a slot key
   to its account): a balance in a token xe knows (xn_jval: the slot
   record's value now, no read through the state), a receive policy (the
   flags' XF_POLICY), a user_tokens entry, an account record's facts (code,
   an existing account with nonce 0, from T14 a configuration commitment:
   xn_jacct, x3_facts_sync). Nothing is dropped: the general segment costs
   the next blocks no fills. The fee manager's balances and collected fees,
   and the tokens' configs, are read every block anyway. The cache then
   reflects the block once it is sealed (x3_sealed: x3_tag).

   The reverse map (slot key to account: x3_rm_put, x3_rm_find) has 4-byte
   cells, 8 per account of xe's account cap (xe_idx.tl xi_cap,
   TL_XE_ACCTS; three keys an account, load at most 3/8): mapped at its
   largest (32 MiB at XI_MAX), touched only in its first 8 x cap cells, so
   its resident part follows the cap (32 KiB at 1,024, 4 MiB at 131,072).
   Account lookups go through xi_find, which probes the capped table.

**The selection's estimate.** xe_pipe.tl's selection caps a block at what
fits the time left over the learned ns a transaction (xpp_xns, a moving
average). A cache filled from nothing is not a cost of the block's size:
x3 reports it (x3_once_us: the cold account fills past X3_FILL_SS = 200 us
a candidate) and xg_propose learns from the execution less it; the first
execution's deadline (imp_b_deadline) moves by it too. The ring and seen
fills (x3_rfill_us) are now the block's own work, at most three reads a
candidate, and are learned. Besides node/propose.tl's rule
(PR_EST_MIN transactions or more, or a capped block that filled its cap)
xe_pipe learns from every block of XPP_EST_N = 32 or more, and a sample is
at most XPP_XNS_MAX = 200 us a transaction. Before this, a bench-box disk3
run's first hot block (809 transactions, 11.4 s, nearly all of it the ring
fill read slot by slot from disk3) set xpp_xns to about 14 ms, the cap to
87 transactions a block, and no 87-transaction block (under PR_EST_MIN)
could lower it: 111.7 tx/s for the rest of the run. That fill (every live
ring slot and its seen entry, up to 3,000,000 of each, in the first block:
11.2 s one by one and 26.8 s batched over disk3 on the bench box at
88e2ab23) is gone: x3_ring_need reads per block only what that block can
reach.

A proposal whose parent is not the block the cache reflects (a decoy, a
nullified view, a rewind, a proposal that failed or never sealed, a cache
whose ring pointer is not the node's) drops it first (x3_drop): a new
epoch (every account's cells and every ring slot stale), the seen table
emptied (the cells of the slots held that epoch deleted, by x3_hold's list,
or past X3_HLD = 750,000 of them the whole 64 MiB zeroed) and the kernel's
pointer read from the node; nothing else is read. Correctness first; the
counter says how often. A drop costs microseconds to tens of ms, no longer
a ring fill.

## The ring and the seen table

NonceManager keeps ring (3,000,000 slots of replay hashes; ring_ptr the
next one written) and seen (replay hash to its transaction's valid_before).
A transaction with replay hash h at slot p = ring_ptr is invalid when
seen[h] > now (a replay) or when the hash old that ring[p] holds has
seen[old] > now (the ring is full); else it zeroes seen[old], writes
ring[p] = h and seen[h] = valid_before, and moves ring_ptr on. The kernel
reads exactly seen[h], ring[p] and seen[old]; xe_hot_put writes what it
wrote.

The cache keeps ring slots, each with its fill epoch (x3_rsl: held when it
is x3_ep), and xe_kern.tl's seen table, whose cells each name a ring slot
holding their hash (the expiry in the XE_EXP column by slot). Every cell
names a held slot: cells are only put naming one, and a drop empties the
table as it unholds every slot. Between blocks (the sealed block the cache
reflects):

- (I1) a held slot holds the node's hash for it;
- (I2) a cell's expiry is the node's seen value of its hash, or the node's
  is 0 and the cell's expiry is at most the time of every later block;
- (I3) a hash with no cell says nothing: the node may hold any value.

**Before the kernel** (x3_ring_need), with m candidates (the most the
kernel can run; each one it runs moves the pointer once) and p0 the
kernel's pointer:

- (a) each slot of p0 .. p0 + m - 1 (mod 3,000,000) not held is read and
  held (I1); its hash is the one a transaction there evicts;
- (b) each of those slots whose hash has no cell: seen[hash] read (keccak
  of the hash as x3_ring_sync and x3_keys do), a cell naming the slot put
  when nonzero (exact);
- (c) each candidate whose hash has no cell: seen[h] read (XR_SEEN, admission's
  key: no hash). Above the block time, it is a replay of a transaction the
  cache never saw: refused here (x3_why 56, the kernel's XE_INV_REPLAY
  code; the generic path refuses it too), with TL_XE3_ARRIVAL=1 the
  candidates after it to the general segment (90). At or below the block
  time (0 included) it reads as no cell does, and stays without one.

All of it is queued through the prefetch seam in two rounds (the slots and
every seen key known so far, then the seen keys of the hashes the slots
read), each issued with one xn_pf_flush before its reads.

**The kernel then decides as the node does.** The replay check of a
candidate h reads a cell that was there (I2: the node's value, or 0 and an
expiry at most now, which reads the same: not a replay), or no cell, where
(c) read a node value at most now (or refused the candidate). The ring-full
check at slot p: p lies in p0 .. p0 + m - 1, held after (a), so ring[p] is
the node's; seen[old] is a cell (I2, or put by (b)) or (b) read 0. Within
the block the node's ring and seen change only by this block's earlier hot
transactions (the general segment runs after), and the kernel's table
holds exactly those writes: an insert puts h's cell (a duplicate is then a
replay), an eviction deletes old's (the node zeroes it), and a slot is
written at most once a block (m is below the ring's size). A candidate the
kernel refuses for any reason leaves the arenas as they were.

**After the block** I1 and I2 hold again. The kernel's writes are to held
slots and its cells exact (valid_before; an eviction deletes). The general
segment writes the slots from the kernel's pointer to the node's, which
x3_ring_sync reads again: each slot's new hash (held from here) and its
seen value (a cell put, or renamed to this slot if the hash had one: the
node's value is its newest insert's), and the evicted hash's cell deleted
when the cache held the slot (the node zeroed it). When it did not, the
evicted hash is unknown; if it has a cell (naming another held slot: a hash
in two slots), the cell stays: the node evicted it only because its value,
the cell's expiry, was at most that block's time (I2's second case), and a
later insert of the hash, the kernel's or x3_ring_sync's, renames it. A
revert the kernel took back (x3_undo) deletes the transaction's cell and
puts the evicted one back with an expiry at most now. A failed execution
or a proposal never sealed leaves the cache unkept (x3_live 0): the next
proposal drops it.

**Why every candidate's seen entry.** A hash whose node entry is live but
has no cell (a transaction included before the epoch: before a drop, the
node's start, or in a block another validator proposed) would pass the
kernel's replay check. (c) reads it for every candidate the kernel can run,
including those after a first refusal. TL_XE3_CANARY=2 skips (c), and the
rpl input's replays (after a drop their hashes have no cell) then run hot
and change the chain.

**What it reads.** At most three values a candidate: its slot (once an
epoch: then held), that slot's hash's seen entry (none for an empty slot,
or a hash with a cell) and its own seen entry (none when it has a cell).
Before the ring wraps the slots ahead are empty; once the cache has written
a slot within the epoch, its slot and its hash's cell are held. A full ring
after a drop or at the node's start costs up to three reads a candidate
until the pointer has come round. Entries written before the epoch expire
at most 300 s (MAX_EXPIRY_SECS) after it began, after which (b) and (c)
could be skipped, but for a genesis's own seen entries (no expiry bound);
not done.

## Counters

The XP line (xe_glue.tl, x3_summary: the last proposal) and the builder's
RESULT line (node_build_xe.tl, x3_result: totals): x3_hot= x3_gen= (hot and
general transactions), x3_fill= (cells read from the node state), x3_inv=
(cached values the general segment changed, refreshed in place), x3_ring=
(ring slots caught up from general transactions), x3_drop= (cache drops,
total), x3_rev= (reverts undone), x3_cut= (blocks cut in the hot segment),
and L's ns a transaction, every phase from xe_exec_run's clock (the XP
line's exe_us = fill + kernel + emit + roots + rest): x3_fill_ns (records
and cold cells, a hot transaction; x3_prep_ns is the records' part: walk,
recovery, hashes), x3_k_ns (kernel and the segment's keys), x3_emit_ns (the
writes, the early r3 stream and the receipts; x3_rcpt_ns the receipts),
x3_rest_us (us, the block's: the execution less the other three and the
roots, so the general segment, the import's per-block work, the cache's
catch-up and every round's re-execution of a block that struck a
transaction; RESULT gives its mean a block. It replaced x3_gen_ns, which
divided this per-block rest by the block's few general transactions and
read as tens of us a transaction); then x3_why=<reason>:<count>,... (why
each transaction of the selection did not run hot; "-" when all did). Then
x3_rfill_us= (us in the ring and seen fills, x3_ring_need, and the drops),
x3_once_us= (the one-time us the selection did not learn: cold account
fills past X3_FILL_SS a candidate), x3_pf= (keys queued for prefetch; 0
over the full state) and xpp_xns= (the selection's learned execution ns a
transaction after this block). RESULT adds x3_blk= (blocks with a hot
segment), the totals of the first three, the final xpp_xns= and
xpp_xs_max= (the largest sample learned, ns a transaction). Both end with
x3_rfill_n= (values the ring and seen fills read from the node:
x3_ring_need's and x3_ring_sync's); the XP line then gives the block's us:
x3_asm_us (x3_hot's end to the import: the general block's assembly and
decode), x3_imp_us (the imports less emit and roots: senders, block begin
and end, the general transactions), x3_aft_us (x3_after), x3_r3s_us and
x3_r3w_us (r3's streaming, early and at the root, and its root wait; 0
without r3) and x3_root_us (the receipts and state roots, the P line's
root_us). Both then give x3_gn= and x3_gh= (run totals: ring slot and
seen records x3_ring_need guessed, and the guesses that were the record).

x3_why's reasons (xe_x3.tl's list): 1 TL_XE=3 off for the block (the fork,
a zone, TL_PAR workers), 2 no hot segment (no cache, or no candidate); the
record: 60 its raw length, 61 not a 0x76 transaction, 62 the walk refused
it, 63 not the hot shape (a fee token other than pathUSD, a fee payer, an
access or authorization list, a protocol or 2D nonce, a virtual recipient,
...), 64 neither transfer nor transferWithMemo, 65 its signature, 66 no
sender, 67 the account index or token ids full; 70 the fee token's side
unread, 71 a cell the state did not answer, 72 a stored fee token
preference; the kernel (xe_nb.tl xe_kwhy's codes): 51 a revert, 52-57
invalid (price, gas, time, fee, replay, the ring full; 56 also a replay
x3_ring_need refused before the kernel), 100 + an XE_SLOW
case (106-109 the fee part, 110-115 the call's configs and flags, 116-118
TIP-1060 credits and overflow, 119 gas); 80 after a gas cut (back to the
queue); 90 after the segment ended (TL_XE3_ARRIVAL=1).

## A follower's import through xe (TL_XE_VERIFY=1)

Status: built, Nov 30 2026. Code: src-tl/xe/xe_x3v.tl (prefix x3v_), its seams
in node/voter.tl vt_apply (xe_vfy_begin before the block's imp_execute,
xe_vfy_end after it; src-tl/xe/xe_none.tl's stubs elsewhere), node/import.tl
(imp_execute1's plain verify branch, xok 2, and its loop's first position,
xe_hot_skip) and xe_x3.tl (a record by ref through x3_srec and x3_sraw, the
block's facts through x3_blk_at, xe_hot_put's verify case). Off by default;
on with TL_XE=3 TL_XE_VERIFY=1 in a STATE_FILES=xe build (2: also an XVB
line a block with its phases' us). TL_XE=4 keeps the generic import (its sealer
process builds the leader's receipts only). Test: tests/xe/multi.sh VERIFY=1 and
NEG=1 (scripts/test.sh GROUP=xe: xe_multi_verify, xe_multi_neg).

Without it, a validator of several verifies another leader's block through
the generic import (~30k tx/s measured on the bench box at 2,500 MHz), and
the leader's cache is dropped at its next proposal, whose parent is that
block. With it, vt_apply's import of a block (a peer's verification, a
finalization's commit, the catch-up and the block store's replay):

1. **The hot prefix** (xe_vfy_begin, after the body check and the senders'
   hints): the block's leading run of 0x76 transactions (at most PR_MAXTX)
   is copied into records of its own (a ref is the block position, never the
   pipeline's slab), each sender the import's hint when it has one (the
   mempool's, the sender cache's, a recovery worker's: senders recovered at
   gossip are not recovered again). Then x3_hot's steps in arrival order: the
   records completed (x3_prep: walk, the senders still missing in one batched
   recovery, replay hashes and seen keys, indexes and columns), the cold cells
   filled, the ring and seen entries read (a live replay hash refuses its
   candidate), and the kernel over the candidates in block order until the
   first it does not run to a plain success (XE_SLOW, invalid, a revert taken
   back, a gas limit past the block's gas left). The block's facts are its
   header's (timestamp, base fee, gas limit, beneficiary), which the header
   checks compared with the parent already. The senders x3_prep recovered
   become hints, so the import's sender loop recovers none of them again.
2. **The import** (imp_execute1's plain verify branch: no TL_PAR workers,
   staged receipts or per-transaction write-back) asks xe_hot_put after
   exec_block_begin, as on the leader: the segment's writes, its receipts at
   0 .. h - 1, gas and lanes. Its loop starts at position h and runs the rest
   generically, so a transaction the kernel refused is the generic path's,
   with its code. The gas used, receipts root, bloom and state root are
   compared with the header's as for any block: a block whose header does
   not match is refused with the generic path's code (E_STATE_ROOT for a
   wrong balance). Any other branch writes nothing and runs every
   transaction (the cache dropped).
3. **The cache follows the block** (xe_vfy_end): imported, the cache catches
   up with what the rest of the block wrote (x3_after1: the ring slots from
   the kernel's pointer to the node's, then each cached cell the journal
   shows written after the segment, x3_inv) and reflects the block (x3_tag
   its digest): the next proposal on it, or the next peer block on it, finds
   a warm cache. Refused: the cache is unkept (dropped at its next use) and
   the node prints "XV <number> refused code=<import code> hot=<h>
   n=<transactions>".

The cache is used when it reflects the block's parent; otherwise it is
dropped first when the block has candidates (as a proposal on another parent
drops it). A block with no candidate on a cache that reflects its parent
arms an empty segment, so the cache still follows it. The blocks xe's own
proposal imports (its ancestors, a round's re-execution, a seal verified as a
peer's) take the generic import (xe_pipe.tl xpp_busy). The XP line adds
xv_blk= (blocks whose leading segment ran on the kernel), xv_hot=, xv_gen=,
xv_keep= (blocks the cache followed), xv_drop=, xv_bad= (refused after a
segment ran), xv_fall= (blocks the import's branch kept off it) and xv_us=.

**Checks.** tests/xe/multi.sh VERIFY=1: four STATE_FILES=xe validators with
TL_XE=3 TL_XE_MULTI=1 TL_XE_VERIFY=1: the same digest at every height, the
same chain over the four RPCs, the receipts of the biggest block the same
JSON over the four, the full validator importing the chain with every root
checked, and on every validator peer blocks through the kernel (Hand run:
24 to 29 blocks, 4,066 to 5,624 hot transactions each) with the cache kept
across them: the proposals' x3_drop fell from 8, 14, 8 and 8 (TL_XE_MULTI
alone) to 1, 0, 0 and 0, and their fills to 0 on warm proposals. NEG=1 runs
one validator with TL_XE_CANARY=1 (its first hot block's recipient one
higher, so a wrong state root): the other three refuse it through the verify
path (XV code 27 after a 55-transaction hot segment, their X line), and the
chain checks hold without it.

**Local measurements** (the shared 5-vCPU Hand, direction only: the offline
builder's chain, XE_PIPE=1 XE=3 TXG=1, 16,000 accounts x 4, FEED=16000: blocks
of 32,000, 16,000 and 16,000 hot transfers, imported from genesis by
node/val_glue.tl's catch-up, "node: vx" lines; scripts/node-build/bench.sh
CHECK=1 with VBIN and VENV, three interleaved reps):

| senders | full validator (TL_PAR=0) | xe, generic (TL_XE=3) | xe verify (TL_XE=3 TL_XE_VERIFY=1) |
|---|---|---|---|
| from the mempool (PREWARM=1: U 2, the pool's senders recovered first) | 13.2 - 13.9 us/tx (72k - 76k tx/s) | 13.0 - 13.6 us/tx (74k - 77k) | 7.2 - 8.1 us/tx (124k - 138k) |
| recovered in the import (U 1) | 19.1 - 20.2 us/tx | 20.2 - 20.7 us/tx | 13.1 - 13.7 us/tx |

(TL_FULL_R3=1 in both xe columns.) A warm 16,000-transaction block in the
first row: 94 to 108 ms through xe against about 200 ms generic; its XVB line
(TL_XE_VERIFY=2): records 1.1 ms, completion 10 ms (walk and two keccaks a
transaction), warm fills 1.3 ms, ring and seen reads 10 ms (each candidate's
seen entry: a peer's transactions were never in this cache), kernel and keys
4 ms; the stages (TL_STAGES=1) put the execution with the segment's writes at
75 ms of 64,000 (494 generic), the block end at 0 (136) and the state root at
120 ms (159). The first block pays its cold fills (40,000 cells, 40 ms).

**On the bench box**: scripts/engine/xe_verify_box.sh replays one xe_box.sh
load's block store into the xe bundle with TL_XE_VERIFY=2, into the same
bundle generic and into the full bundle, N=3 each, interleaved, and prints
each arm's import tx/s (the catch-up's stage sums) beside the leader's (the
load's tps and its XP lines' execution rate). Nov 30 2026, this code on
192a5013: one m4-metal-large in FRA (EPYC 9254), cores 0-7 at 4,059-4,060
MHz before, between and after. The leader, at X-M4's settings (150k
offered; docs/REAL_STATE.md), included 106,729 tx/s: 335 blocks, 6,691,065
transactions, its chain all_ok in xe_box.sh verify. Its senders are
recovered in the import (U 1):

| arm | import tx/s (3 replays) | median | all_ok |
|---|---|---|---|
| xe verify (TL_XE=3 TL_XE_VERIFY=2) | 58,965 / 59,176 / 59,187 | **59,176** | 3/3 |
| xe, generic (TL_XE=3) | 44,117 / 44,208 / 44,223 | 44,208 | 3/3 |
| full validator (its defaults) | 41,097 / 41,271 / 41,582 | 41,271 | 3/3 |

The verify path ran 6,684,323 of the 6,691,065 transactions on the kernel
and the execution stage fell from 36.7 s (generic) to 2.9 s, so the
follower verifies at 1.34x the generic import but 0.55x the leader's rate.
What is left is the senders (58 to 59 s in both xe arms, recovered on one
core: x3_prep's batched recovery is 53 s of xe verify's 113 s; 0.4 s in the
full validator, whose TL_PAR workers recover them) and the state root (35 s
in xe verify).

**Not done.** With xe's intake (TL_XE_SRC=1) the consensus process's
mempool does not hold the transactions, so their senders come from the
recovery workers' jobs or x3_prep's batched recovery, not from admission's
records (no lookup by hash there yet). The import still hashes every 0x76
transaction's replay hash for exec (hd_ftk_block) while x3_prep hashes the
prefix's again. A block whose hot transactions are not its leading run (the
old path's order) runs only its leading run on the kernel.

## Hot transactions gossiped (TL_XE_GOSSIP=1)

Status: built, Nov 30 2026, off by default. With xe's intake (TL_XE_SRC=1)
a hot transaction a validator's RPC admitted stayed in that validator's
admission pool, so with TL_XE_MULTI=1 it waited until that validator led.
With TL_XE_GOSSIP=1, src-tl/xe/xe_src_adm.tl xsa_pump sends each hot record
admission admitted (flags hot, sender, admitted; transfer or
transferWithMemo) to the gossip peers as it reaches the leader's queue: its
raw bytes and the sender its front worker recovered, in node/val_glue.tl's
version 2 batch (node_gossip_tx), which a peer admits with that sender
while its own recovery job runs. A peer pools it from its mempool as a
general record (xe_in.tl xin_mfeed), whose walk finds it hot (x3_prep).
Once a finalized block holds it, the sender's admitted copy is freed when
the selection meets it (xe_src.tl xe_src_gone: mp_was_included), not
proposed again. Records admission refused and the general tier are not
gossiped from here, and a peer's copy never reaches its admission, so
nothing echoes.

Test: tests/xe/multi.sh GOSSIP=1 VERIFY=1 (scripts/test.sh xe_multi_gossip):
every validator with TL_XE_SRC=1 TL_XE_GOSSIP=1 and admission in the
consensus process (TL_XE_ADM_PROC=0), the hot transfers (6,400) sent to
slot 2's RPC only: all admitted and included, and every validator led blocks
with hot transactions (Hand run: 1,710, 2,133, 750 and 1,807 hot), the
chain, receipts and full-node import checks as before. GOSSIP=0 sends them
the same way without TL_XE_GOSSIP: only slot 2 proposes them.

**Not done.** With admission in its own process (TL_XE_ADM_PROC=1, the
default since 29a20b37) a validator's consensus process cannot index an
address its own admission never saw (xe_idx.tl xi_get_ax: the account
index has one writer, admission's process), so peers include the gossiped
transfers on the generic path (x3_why 67), and TL_XE_VERIFY runs a peer
block's transfers between such accounts generically too. Feeding gossiped
records to the peer's admission (a ring from the consensus process to
admission, as the front workers' staging) or a second index writer would
lift it.

## The state root off the leader (deferred root): the store's half built

What still waits on r3 is the leader itself: xg_propose executes a block and seals it in one call, and the seal
needs the block's state root (the header holds it, the digest covers the header, and the candidate, the overlay,
the kept receipts and the finalization keep are all keyed by the digest). Streaming earlier and more workers
shorten the wait (docs/REAL_STATE.md "the root wait"); taking it off the leader needs the pipelined propose's shape
(node/pipe.tl, docs/ARCHITECTURE.md "Pipelined propose"): block N + 1 executes on N's provisional post-state while
r3 roots N, and N is sealed and returned once its root arrives. No consensus change for a lone validator, which is
the only one xe's pipeline proposes for; what it takes:

- Store (built): store/state_r3.tl's sr3_post (the root's stream and r3_close(N), no wait; a ticket) and
  sr3_take(ticket, out32) (r3_root(N)), with every other root (state_root, sr3_mm_cur's catch-up for proofs and
  images, sr3_cap's restart, loads) reading a posted one first, and a dropped block's posted root read and discarded
  or left (a rewind only marks records dirty, so r3 needs no undo); its API note heads the file, docs/engine/r3.md
  "Deferred root" has the rest. Not yet: over it the pipeline's store interface (pp_st_defer, pp_st_ready,
  pp_st_attach, pp_st_drop) for the in-memory node with r3, whose only implementation today is the test fake
  node/pipe_st_full.tl (it roots at once).
- xe_pipe.tl: xg_propose split as pp_propose is: the pending block parked as posted; a call executes the next
  block on its provisional digest (x3_hot's parent, x3_sealed and xe_fin_keep keyed by it, then renamed with the
  candidate slot and the overlay, pp_st_rename), attaches the pending root, seals with this call's view and extra
  data, rewrites the next block's EIP-2935 history slot to the real digest and executes it again when it read the
  parent's hash (tp_bh_guard; the hot segment never does), then posts the next root.
- Glue: xe_glue.tl and node/pipe_glue.tl both take val_glue_prop.tl's place, so one glue carrying the cadence
  (ppg_cadence), the candidate journal kept before a proposal returns (pipe_cand.tl ppc_keep) and the extra-data
  rule (pp_xok).
- Checks: xe twins of tests/node/pipe (chains byte-identical with and without, BH=1/2 re-executions, decoys,
  refused deferrals) and tests/node/pipe_devnet on a STATE_FILES=xe bundle.

Returning N after N + 1's execution moves a block's latency from its own root wait to the next block's execution;
the leader's busy time loses the wait.

## Running it

- Offline: `XE_PIPE=1 XE=3 scripts/node-build/bench.sh` (the builder nb-xe-xepipe with
  TL_XE=3; CHECK=1 imports the chain with the full validator).
- Node: a STATE_FILES=xe validator (scripts/node-devnet/build-validator.sh
  with STATE_FILES=xe, or `STATE_FILES=xe sh scripts/harness/pack.sh`) run with
  TL_XE=3 in its environment; a lone validator (vd_n <= 1) proposes through
  xe's pipeline and prints x3_* on each XP line. TL_PAR set explicitly turns
  it off (its workers would read the state before the hot segment's writes).
- Forks: T12 to T15 outside zones (X-M1's gate in xe_block_begin; from T14
  an account with a configuration commitment is the generic path's, as
  xe_acc); other forks run every transaction through the seam. A fork
  change between proposals drops the cache.

## Checks

tests/node/xe_x3/run.sh builds each input three ways on the offline builder:
TL_XE unset, TL_XE=3 TL_XE3_ARRIVAL=1 (its chain byte for byte TL_XE
unset's: the B and R lines, a block hash covering its state, receipts and
transactions roots, bloom and gas) and TL_XE=3 (hot first: the full
validator imports its chain, "RESULT check all_ok=1", and where every
transaction runs hot it equals TL_XE unset's too):

| input | what | TL_XE=3 x3_hot / x3_gen | arrival order | also |
|---|---|---|---|---|
| txg | TXG=1 | 1,600 / 0 | the same | |
| mix | MIX "1 1 1 1 30 1" (EIP-1559, protocol and 2D nonces, fresh accounts, expiring with the fee token left to the call's, fee-token payers, interleaved in arrival order), failed ones retried | 1,556 / 220 | 280 / 1,496 | x3_fill 1,800 (808 in arrival order), x3_inv 380, why 61:64, 63:228 |
| memo | TXG=1, every call transferWithMemo | 1,600 / 0 | the same | |
| decoy | TXG=1, NB_DECOY=3 | 2,050 / 0 | the same | x3_drop 3 |
| cut | TXG=1, block gas limit 2,000,000 | 1,600 / 0 | the same | x3_cut 45, why 80:3,181 |
| t15 | TXG=1, 55% transferWithMemo, T14 and T15 from genesis | 1,600 / 0 | the same | chains only (*) |
| t15mix | mix on that genesis | 1,556 / 220 | 280 / 1,496 | chains only (*) |
| noacct | TXG=1, holders with no account record | 1,600 / 0 | the same | |
| cap | mix with TL_XE_ACCTS=1024 | 1,556 / 220 | chains identical | |
| evt, evf | TXG=1 on a ring that has come round (TL_NB_RING=7000; evf with a live slot) | 1,800 / 0 | the same | why 54:18,600; x3_rfill_n 26,855 |
| evm | the mix on such a ring | 772 / 3,692 | | |
| rpl | evt with NB_DECOY=3 and replays (bench.sh REPLAY "40 900": every 40th transaction again 900 lines later, v byte 27/28 as 0/1: another transaction hash, the same replay hash) | 2,378 / 0 | the same | x3_drop 36, why 56:22 (replays refused), 54:19,223 |

On every input the ring and seen fills read at most three values a
candidate (x3_rfill_n at most 3 x (x3_hot + x3_why's counts) + 2 x
x3_ring): no fill of the whole ring.

(*) The full validator refuses the builder's block 1 on the T15 genesis
with TL_XE unset too (tests/node/xe_m1 says the same), so there the chains
are the check. Canaries on mix, in both orders: TL_XE3_CANARY=1 skips the
refresh, TL_XE_CANARY=1 adds 1 to a balance the kernel writes; on rpl, in
both orders, TL_XE3_CANARY=2 skips the candidates' seen entries (c), so a
replay whose hash the cache never saw runs hot; each changes the chain.
Not covered: a revert in the hot segment (no input reverts; x3_rev counts
them). A transaction can repeat a replay hash only with the same
valid_before (the hash covers it), so a hash repeated after its expiry is
the ring's own (evt's hashes in two slots), not a later transaction.

The mix found the journal epoch (step 4): without the new epoch, exec's
batched write-back of a balance the hot segment had written in the same
epoch left no journal entry, the stale cell went into a later block, and
the validator refused it (E_STATE_ROOT).

## Measurements

The on-demand ring fill (the Hand, the offline builder XE_PIPE=1 XE=3 on
evt's ring: TL_NB_RING=7000, 2,000 accounts x 4, TXG=1, BMS=2000; before
is main 88e2ab23's fill of the whole wrapped ring):

| | blocks of 150 (FEED=1500) | blocks of 4,000 (FEED=0) |
|---|---|---|
| x3_rfill_us, before / after | 626,586 / 12,392 | 673,295 / 11,991 |
| node reads by the ring fill | ~3,007,000 (every slot, each live hash's seen) / 26,855 (1.3 a candidate) | ~3,007,000 / 22,455 (2.8 a hot transaction) |
| first block's exec_us | 631,072 / 4,158 | 739,656 / 68,234 |
| exec_tx_s | 2,419 / 13,264 | 10,022 / 63,936 |
| x3_once_us | 626,586 / 0 | 673,295 / 0 |

Shared 5-vCPU Hand (direction only for time), the offline builder (XE_PIPE=1)
over two inputs, two interleaved rounds of the four modes (TL_XE unset,
TL_XE=1, TL_XE=3 TL_XE3_ARRIVAL=1, TL_XE=3), the builder's exec_tx_s:

| input | unset | TL_XE=1 | TL_XE=3 arrival | TL_XE=3 |
|---|---|---|---|---|
| txgen-like: 48,000 TXG transfers, 55% transferWithMemo, 4,000 senders holding only storage (TL_NB_NOACCT), FEED=4000 | 11,792 - 13,137 | 15,978 - 16,495 | 51,419 - 51,464 | 48,546 - 48,562 |
| load-like mix: MIX "1 1 1 1 30 1", 2,000 accounts x 8, FEED=4000 (5 blocks, 15,628 included, 1,116 struck and retried) | 6,688 - 6,702 | 7,343 - 7,546 | 13,994 - 14,845 | 20,118 - 21,722 |

On the mix TL_XE=3 runs 13,708 of 15,628 hot (arrival order: 68) with
6,000 fills (0.44 a hot transaction) and 2,784 values refreshed after the
general segments; x3_why=61:492,63:2544 (the EIP-1559 transfers, and the
0x76 ones on protocol or 2D nonces). Per hot transaction: records 14.6 us
(sender recovery: the bench's v0 records carry no sender, which the node's
sender cache gives), kernel with keys 1.0-2.3 us, emit 6.7-8.6 us. On the
txgen-like input every transaction runs hot either way (x3_why=-), 10,000
fills for 48,000 (one per account and token).

Before the reorder and the refresh, ADMIT's node run (load.sh 150k, the bench
box, main 7994e09) ran 9% hot (x3_hot 172,824 of 1,867,315: the hot
segment ended at a block's first refused transaction) with 15 fills a hot
transaction (each general transaction's writes dropped its accounts' cells).
