# One state interface: xe's hot tier over disk3's cold tier

Status: 2026-11-28. The contract between the in-memory execution engine xe (hot tier: arenas, key table,
write set) and disk3 (cold tier: the resident record table store/v3_rt.tl, datadir v2 behind the stager,
roots through r3). xe's side, layouts and sizes are in [xe_state_iface.md](xe_state_iface.md) (code:
src-tl/xe/xe_st.tl, xe_cold_mem.tl); disk3's record-table mechanics in [disk3.md](disk3.md) sections 2,
3.1, 11 and 13; r3's contract in [../ENGINE.md](../ENGINE.md) section 9. This page is what each side may
rely on from the other. disk3's side is node/state_disk3_xe.tl (`d3_*`, `xc_*`, linked with D3_XE=1 in
node/sources.sh); its differential test against STATE_FILES=full is tests/node/state_disk3/xe.sh.

## 1. Processes and who owns what

```mermaid
flowchart LR
  ADM[admission: forked reader] -- prefetch: device reads into v3_rt --> RT[(v3_rt: resident records)]
  ADM -- key lists --> L
  subgraph L[leader L: the only owner]
    KT[(xe key table)]
    WS[(write-set ring + old values)]
  end
  SH[shards] -- xq rings: their final entries --> WS
  L -- d3_fill_ahead / xc_fill --> RT
  L -- committed values --> AR[(xe arenas)]
  L -- r3_slot / r3_acct / r3_delacct / r3_close --> R3[r3 workers]
  L -- d3_commit: ring range + r3 roots and records --> STX[stager]
  STX -- reads ring + key table --> WS
  STX -- WAL, delta layers, merges --> V2[(datadir v2)]
  L -- d3_release: final value, mark cleared --> RT
```

| thing | the one writer | token | who may read |
|---|---|---|---|
| xe key table, write-set ring, control page | L | `XsOwn` (`xs_own`, exit 93 in a child) | L; shards write only their own xq rings (xe_ring.tl), which L copies in with `xw_take`; the stager reads by kid and ring index |
| xe arenas | L at fill, each shard its own columns | none (xe's partition rule) | shards, L |
| v3_rt (records, seqlocks, epochs, xe marks) | L | `V3Own` (`v3t_own`, exit 92 in a child) | L; forked readers holding a reserved v2 reader slot, at a pinned epoch |
| r3's ring | L | `R3Prod` (`r3_prod`, exit 100 in a child) | r3's workers |
| datadir v2 (staging, layers, WAL, merges) | the stager | `v2l_set_owner` | L and forked readers through v2 reader views |

Rules both sides keep:

- **L maps everything, before any fork**: `xs_plan` and `xm_open` (xe's one mapping), `xs_open`, then `d3_xe_attach`, then the store's open (which
  forks the stager and r3's workers, so both see xe's regions). A token made before a fork and used after
  it is a compile error (tl0c 118); a forked process that calls an owner function halts.
- **Shards hold no store handle and no reader slot.** Everything a shard reads is in xe's arenas.
- **A forked reader of disk3** (the split mempool process, a claimed build child) needs a v2 reader slot
  reserved by L before the fork (`d3_xe_reserve`) and its own claim in the child (`d3_xe_reader(slot)`).
  Any other forked process that reads the state halts (92) before it touches the table.

## 2. Keys: the hand-over

A key is in exactly one tier at a time, and it moves only by an explicit hand-over:

1. **Cold.** Its committed value is v3_rt's entry (resident) or the store's (not resident). Admission's
   prefetch makes the keys of the txs it admits resident (one io_uring batch; the device read happens
   there, off L). Or L posts the kids it will fill (`d3_fv_post`) and a forked reader answers them with their
   committed values and epochs; `d3_fv_take` inserts the answers the epoch rule keeps (disk3.md section 13).
2. **Fill** (L: `d3_fill_ahead(kids, n, out)`, `xc_fill(o, kid, kind, out32)`). The entry is made resident
   if it is not (a key admission did not prefetch: one batch for the block's misses, counted), its
   committed value goes into xe's arena, and the entry is **marked xe-owned** (v3_rt word 0 bit 4). From
   then on xe holds the tip, and the entry's committed value is stale from xe's first write. Marked
   entries are never evicted.
3. **Hot.** xe writes the key in its arenas and emits write-set entries. disk3 makes no versions of it.
4. **Release** (L: `d3_release(kid, val)`, `d3_release_acct(...)`). Allowed only when the committed
   watermark (section 4) is past the key's last write and no pending block writes it. L writes the final
   committed value into the entry, clears the mark and stamps the table's epoch: the key is cold again.

**Reads at an epoch.** A forked reader pins a table epoch E and takes a resident entry only under the
seqlock rule (disk3.md 3.1). **An xe-owned entry is a miss for it**, answered by the store at E exactly
(its v2 view at E; a lagging view is moved to E first, `v3t_rd_lag_need`), since the entry's value may be
older than xe's committed writes. On L, `d3_read(kid, out)` gives a key xe holds from the store at the
committed head (the stager drained first) and any other key from its entry; it never inserts.

## 3. The write set

One format feeds r3, the stager and xe's undo log: per written key per block, one 40-byte entry
(`kid u32 | kind u32`, then the 32-byte big-endian value) at monotonic ring index `off + j`, with a
parallel 32-byte old value (the committed value before the block). Keys are xe kids: the key-table entry
holds keccak(addr), keccak(slot), the raw slot and the raw address, hashed once at intern, and nobody
downstream hashes a key again. Kids are xe's, never v3_rt entry indexes (those move under eviction and
are never persisted).

| kind | value | r3 | stager |
|---|---|---|---|
| SLOT | the slot's word (zero deletes) | `r3_slot(hown, hslot, v)` | put or delete, both hashed keys |
| ABAL, ANONCE, ACH (one group, in order) | balance, nonce (low 8 bytes), code hash (zero: absent) | one `r3_acct`; ACH zero: `r3_delacct` | account put, or delete when ACH is zero |
| ACC (right after its group, whenever the commitment is nonzero or changed; without it the commitment is zero) | TIP-1108 commitment | part of that `r3_acct` | the account's commitment |
| DEL | unused | `r3_delacct` | account delete with its storage |

The ordering rules (the only ones: no sequence numbers, nothing downstream dedups):

- **One entry per key per block, carrying the final value**, from exactly one emitter (xe's partition).
- **An owner's DEL comes before every slot write of that owner in the block**, with the account's group
  beside it (ACH zero when it stays absent): r3's delacct wipes the owner's storage, and the group's old
  values are what an undo needs. xe puts L's own entries, where DELs come from, first in the range.
- **A contract the block creates has its account group in the same block as its first storage write**
  (r3 needs the account's leaf or an `r3_acct` in the block).
- Across keys order is free: r3 and the stager are last-write-wins per key and see one write per key.
- **An ACC after a group with ACH zero applies nothing**: it carries the old commitment for an undo, and
  the account stays absent (r3 takes the group as one `r3_delacct`, the stager as a delete). Applying it as
  a commitment write would re-create an empty account.

Entries may stream into r3 before the block closes: `d3_r3_range(off, n)` while the block runs (the
nonce keys, final as each shard's ring batch is taken), `xc_block(o, off, n)` for the rest at close.

## 4. Blocks: close, register, commit, drop, watermark

```mermaid
sequenceDiagram
  participant L
  participant R3 as r3
  participant D3 as disk3 (on L)
  participant S as stager
  L->>L: xw_begin, xw_put / xw_take, xw_end (range off, n)
  L->>R3: d3_r3_range (shard batches, as they are taken)
  L->>R3: xc_block(off, n): the rest
  L->>R3: d3_xe_close(num): r3_close
  L->>D3: d3_xe_root(bn, root): root, storage roots, bucket records kept
  L->>D3: d3_block_ws(d32, parent32, off, n): O(1) bookkeeping
  Note over L,D3: consensus finalizes d32
  L->>D3: d3_commit(d32): destroys wipe resident slots, table epoch moves
  D3->>S: entry: ring range + r3 roots and records
  S->>S: stage the range from ring + key table, finalize, done := epoch
  L->>L: xs_set_committed(d3_xe_committed()), xk_reclaim, xw_release
```

- **Register.** `d3_block_ws(d32, parent32, off, n)`: the block's ring range, digest, parent (a pending
  block or the committed head) and the r3 close that rooted it. No probe, no copy.
- **Commit** (`d3_commit(d32)`, d32 a child of the committed head, in order). disk3 zeroes the resident
  slot entries of every account the range destroyed (`v3t_xe_wipe`), moves and publishes the table's epoch
  (`v3t_xe_commit`), hands the stager one entry (the range, r3's root, storage roots and bucket records),
  drops every pending block not under d32 and re-parents d32's children to the head. The stager stages
  the range from xe's ring and key table (accounts first, then slots with both hashed keys), finalizes v2
  and publishes done := the epoch. **A block is committed once the stager finalized it**: the WAL record
  is written and synced by the stager, and a crash before that recovers to the previous committed head.
- **Drop** (`d3_xe_drop(d32)`): the block and its descendants are forgotten; xe undoes them in r3 first
  when r3 stands on them.
- **Watermark.** `d3_xe_committed()` is the newest block the stager finalized; r3 closed every block
  before its commit, so it is min(stager done, r3 closed). L publishes it with `xs_set_committed`, and only
  then may xe `xk_reclaim` kids freed at or below it, `xw_release` a committed range, and release keys whose
  last write it covers. The stager and r3 may assert `xk_reusable(kid, N) == 0` for every kid of a block N
  they still hold.

## 5. Fork switches

xe's arenas hold the tip only, and disk3 keeps only each pending block's range, digest and parent (no
per-write versions: a probe and an insert per write would cost L 7-12 ms a block). A switch from tip A
to tip B over their common ancestor C:

1. xe undoes A's blocks down to C in its arenas from the old values, and L calls `xc_undo(o, off, n)` for
   each, newest first: disk3 streams the old values into r3 last entry first (an account group whole) and
   rebuilds in r3 every account the range destroyed (its storage from the store and the path). A range
   with a DEL but no group for that account is refused: the fields before the DEL are not in the write set.
2. For each block from C to B, oldest first, `d3_ws_of(d32)` gives its range; xe re-applies it in its
   arenas and L calls `xc_block(o, off, n)`.
3. A destroy undone outside `xc_undo`: `d3_r3_rebuild(kid, ...)`.

A block L closes and roots but then rejects (its root mismatched, or a transaction was invalid) is
undone the same way, `xc_undo(o, off, n)` of its range, without `d3_block_ws`: disk3 rebuilds its
destroyed accounts on the block r3 stood on before it, and the next block on that parent streams whole.

All of it is off the hot path: a switch happens only when consensus picks another proposal.

## 6. What each side assumes, and what holds it

| assumption | held by |
|---|---|
| no device read on L in steady state | a forked reader's answers for the keys L posts ahead (`d3_fv_post`, `d3_fv_take` under the epoch rule, disk3.md section 13); admission's prefetch; L's misses are batched and counted (`d3_xe_stat` 0, 1, 12-19) |
| a forked reader never takes an xe-owned entry's stale value | the `v3t_rd_a` / `v3t_rd_s` miss rule; tests/store/v3_rt.sh canaries 12, 13 |
| eviction never drops an xe-owned entry | `v3t_evict_s1` / `v3t_evict_a1`; canary 11 |
| no answer from disk3's nonce ring and seen tables (they copy committed values that are stale for xe-owned entries) | `d3h_open` turns them off in xe mode (off 13); tests/node/state_disk3/xe.sh checks it |
| disk3 in xe mode equals full mode after every block and commit | tests/node/state_disk3/xe.sh: the same G, E, R and C lines as STATE_FILES=full, and the stager's store root equal to the head's after every commit |
| kids stay stable while a consumer holds their block | `xk_reusable`; tests/xe_st |
| undo then re-apply gives the same roots | tests/xe_cold (in memory); xe.sh's switches and rebuilds (disk3) |

## 7. Phases: xe over disk3 in the node

Agreed by xe's lead, its state-interface lane and its scheduler lane. Neither phase is on main yet: `XE_COLD=disk3`, the scheduler's `TL_XE=3` blocks and
the arena invalidation below are being built.

- **Phase 1 (being built): disk3's overlay is the one source of truth.** `STATE_FILES=xe XE_COLD=disk3` builds
  xe's files over disk3's state files (node/sources.sh) instead of the in-memory state. xe reads and writes
  only through disk3's state interface: `xe_nst.tl` (`state_sload`, `state_sstore`, `state_account`;
  disk3 answers `state_hint_*` with no handle) and, for the scheduler's `TL_XE=3` blocks, `xe_cold_mem.tl`'s
  `xc_fill` / `xc_block` over disk3's `bk_state_*`. Its arenas are a cache: a key the general tier
  (imp_execute) writes is invalidated there, so the next fill reads it again. disk3 makes versions, roots
  through r3 and stages through the stager exactly as for `STATE_FILES=disk3`, and no entry is ever
  xe-owned. The check is the same blocks through `STATE_FILES=disk3` and `STATE_FILES=xe XE_COLD=disk3`:
  every state root, receipts root and transaction result alike.
  (In progress: that program needs a larger label table than main's seed has, and tl0c's global
  layout puts xe's globals past 2 GiB when disk3's large arrays are linked first, which raises xe's
  `@insns` bounds. `XE_COLD` lands once the compiler fixes for both are on main.)
- **Phase 2: xe's arenas hold the tip.** Once the general tier emits its writes into xe's write set
  instead of disk3's overlay, `xe_cold_mem.tl` gives way to node/state_disk3_xe.tl (`D3_XE=1`): keys
  are handed over (section 2), the block's range streams into r3 from L and the stager stages it
  (sections 3 and 4). One switch moves both tiers. Until then a key has one writer only because the
  seam is not linked: with the general tier writing through `bk_state`, a key xe holds would have two.

### 7.1 Phase 2: the plan (2026-11-30)

The approved disk-tier plan. Measured: xe over disk3 costs L 12.07 µs/tx against 7.36 in memory (docs/REAL_STATE.md, "the disk
tier costs L 4.7 µs/tx"). Phase 2 removes the version chains on L (~1.85 µs/tx: d3_slot, bk_state_sstore) and the ring and
seen fill's reads (~1.61). It is fitted to xe's pipeline: L executes block N+1 while later stages finish N. A finalize stage
off L takes each block's sealed write set. Roots, then the seal, go through pipe.tl's deferred-root path. Parallel
execution merges its shards' writes into one write set per block before the seam sees them.

**Contract.**

1. **Reads on L come from xe's arenas only.** The block's own writes are there, and so is every key xe holds. A key the
   arenas lack is handed over through xc_fill / d3_fill_ahead (section 2): its committed value becomes an arena cell and the
   record-table entry is marked xe-owned. L calls no d3_slot, v3t_sfill or bk_state_*. A key not prefetched is read
   through the forked reader (d3_fv_post / d3_fv_take), never from the store on L; a miss on L is counted (d3_xe_stat).
   Under TL_XE_PF_STRICT=1 (tests) it halts.
2. **Writes on L go to the arenas and the write set**, in program order: the hot segment's entries, then the general
   tier's (coalesced on L), with account groups and DELs where they occur, each carrying the key's old value. Both tiers
   share one ring and one range per block. The record table makes no version for an xe-owned key, and its journal
   (v3t_jpush) is not written for one. x3's invalidation reads the block's write-set range instead (xn_jn / xn_jent
   over xw_*).
   **xw_coalesce** (IFACE) runs on the finalize stage over the closed range, before r3 and the stager read it:
   - it keeps the last entry per kid, carrying the first entry's old value;
   - it drops every Slot entry of an account that a later DEL in the block removes;
   - its output is in section 3's order: account groups and DELs first, then one Slot entry per key.

   Section 3's order therefore holds for what r3 and the stager read, not for what L writes. The one exception is the
   expiring-nonce slices that stream to r3 before finalize (xr3_part): they cover only keys the general tier cannot
   write, and xw_coalesce counts any violation.
3. **Finalize (off L, one version per block).** It takes block N's sealed range (xw_begin..xw_end), streams it once to
   r3 (xc_block: d3_r3_range for the entries already final, the rest at close) and registers it with disk3
   (d3_block_ws). When consensus finalizes N, d3_commit hands the range to the stager, which stages it from the ring and
   the key table (section 4: nothing hashed or staged twice). Finalize then acknowledges.
4. **Retention.** The arenas keep block N's entries, and the stager and r3 may read N's range, until finalize
   acknowledges r3's close and the stager's done for N. Only then are N's ring range and freed kids released
   (xs_set_committed, xw_release, xk_reclaim). Keys whose last write is at or below the watermark may then go back to
   disk3 (d3_release; section 2). The tip retained is pipeline depth × block writes: at 400k tx/s, 3 blocks of
   ~160k tx × ~5.75 entries × 72 B ≈ 0.2 GB of write-set ring (est.). IFACE measures it against ALLOC's 25.77 GB budget.
5. **Forked readers** (the split mempool process under TL_XE_SRC=0, verifier and build children) keep reading the
   table at a pinned epoch. An xe-owned entry is a miss for them, answered by the store at that epoch (section 2's rule,
   canaries 12 and 13). Fork switches undo through xc_undo (section 5).
6. **Build and knob.** node/sources.sh links node/state_disk3_xe.tl (D3_XE=1) into STATE_FILES=xe XE_COLD=disk3, in
   place of state_disk3_xestub.tl. At run time TL_XE_D3P2=1 turns phase 2 on; TL_XE_D3P2=0, the default until its
   box A/B wins, keeps phase 1 (bk_state on L). One switch moves both tiers: no key ever has two writers.

**Ownership.**

| piece | owner | files |
|---|---|---|
| the contract above, the build switch and knob, finalize streaming (d3_block_ws, d3_commit, xc_block from finalize), retention and release, the tests below | W8 | node/sources.sh, node/state_disk3_xe.tl, xe/xe_nst_d3.tl |
| xn_wr's switch to xw_put, the write set's sizing and retention measurement | IFACE | xe/xe_st.tl, xe/xe_nst_d3.tl's xn_wr |
| the general tier's write front over the arena and write set, and the d3_xe_on() branches in bk_state_* | W13 | a new xe/xe_gw_d3.tl, node/state_disk3.tl |
| the ring and seen fill: the nonce tables' dump into xe's ring and seen arenas off L (xn_ring_dump_req / xn_ring_dump_get in xe_nst_d3.tl, 0 elsewhere) | W14 | node/state_disk3_hot.tl's d3hf_*, a new xe file, those two accessors |
| the commit split: L's d3_commit keeps its bookkeeping, v3t_xe_commit and the destroys' wipes; d3x_build_xe and d3x_publish move into the finalize stage, which publishes to the stager and acknowledges durability (D3X_DBLK >= N); r3's roots ring (d3e_xa) shared, mapped before the forks | W12 with ADMIT | node/state_disk3_xe.tl's d3_commit, node/state_disk3_stx.tl |
| the stager taking the range (section 4) | W1b | node/state_disk3_stx.tl |
| the finalize stage it hooks into | ADMIT / ALLOC (xe) | |

**Checks, before the knob is on by default.**

- tests/node/state_disk3/xe.sh and the xe_d3 group's pipe_devnet run under TL_XE_D3P2=1 must match STATE_FILES=disk3 and
  STATE_FILES=full on every state root, receipts root and transaction result. This includes TL_D3H_CHECK=1, a restart
  (step 4) and the canaries: a stale xe-owned value taken by a forked reader, a write that skipped the write set, and a
  release below the watermark. Each must be caught.
- TL_XE_PF_STRICT=1 runs show no store read on L.
- Box A/B, N=3 interleaved at 10 and 75 GiB, 150k offered, against TL_XE_D3P2=0 and against xe in memory at the same commit,
  with L's µs/tx per stage. Every chain is replayed (the disk3 replayer, and the full validator once the importers' block 0
  agrees).

## 8. Parallel execution over disk3

Two kinds of parallel execution have to run over disk3, and they need different things from it.
Verifier workers belong to disk3 without xe: with `D3_XE=1` no kept overlay slots exist (the stager's
entry is built at the commit), so the ring base below does not apply, and xe verifies with `xe_par_block`,
whose shards touch no disk3 call (xe_par.tl calls no `bk_state_*`, `d3_*`, `xc_*` or `v3t_*`). Today
disk3 vetoes both (`if_par_veto`, node/state_disk3.tl at the store's open and at every block's begin):
every block runs in the validator's process, because a forked worker reading the record table would
race its one writer, and a worker writing would halt (93).

| | verifier workers (TL_PAR, persistent vpx) | xe's shards (`xe_par_block`) |
|---|---|---|
| what a worker reads | the state at the block's parent: committed values plus the pending path above the head | only xe's arenas, which L filled before the block |
| what it writes | nothing shared: a record of its transactions' reads and writes | its own columns and its own xq ring of final write-set entries |
| who merges | the verifier replays each record whose reads still match its own state (`imp_px_trust_rec` / `imp_px_commit_rec`), in block order, into disk3's open block | L copies the rings into the block's write-set range (`xw_take`), one entry per key |
| r3 and the stager see | the verifier's writes, through disk3's write calls (`d3s_*`), as today | one write-set range: L streams it into r3, the stager stages it at commit (sections 3 and 4) |
| disk3 must provide | per-worker read views at the parent (8.1), and the veto lifted for those forks only (8.3) | the fill API and the block range (sections 2 to 4): nothing per shard |

### 8.1 Per-worker read views (verifier workers)

A worker is a forked reader (disk3.md 3.1) that also sees the pending path between the committed head and
the block's parent. disk3's build child (disk3.md section 12, `d3c_*`) already is exactly that, for one
child. N workers generalize it:

- **Slots.** L reserves one v2 reader slot per worker before the fork (`v2e_reserve`; the store has
  `V2E_SLOTS` = 64, shared with the split mempool process, the build child and the stager's view). Each
  worker claims its own (`d3r_start`, `v3t_rdhold_set`), so its children inherit none.
- **Epochs.** A worker pins the table's committed epoch at its claim and at each block's begin. A value
  is taken from the table only under the seqlock rule, and a miss reads the store at that epoch through
  its slot (`v3t_rd_miss_ok`, or the lagging rule `v3t_rd_lag_ok` with the stager on). Workers never
  insert: a miss costs a store read in the worker, off the verifier's path.
- **The pending path.** A worker's private overlay holds, as a base below its journal, the writes of the
  path from the head to the parent, as the build child's does. Kept slots come from the stager's shared
  ring (disk3.md section 11: each kept slot's write set is built there at its keep, published in order at
  its commit, in memory mapped before the fork). The ring is a sound mirror only for kept slots, and only
  with a validity check at every read of its bytes, not once at the claim: the lowest position a cut
  moved the head back to (`D3X_CUTLO`) must not be below the entry's start, and the entry must lie inside
  the ring's write end (`D3X_HMAX`). A cut never overwrites published bytes, but it can rewrite the region
  above its position. A worker that finds the ring moved drops its share (the verifier runs those
  transactions itself).
- **The rest of the path** (a slot that was not kept: a destroy, a root not from r3's close at it,
  another fork's slots) is not in the ring: L exports it at every hand-off, as `d3c_arm` does. So
  persistent workers cannot follow the ring alone: every fork switch needs that export. In the pipelined
  validator nearly every block is kept, so it is rare, but not never.
- **At a commit** a persistent worker drops the committed slot from its base and pins the new committed
  view (`d3r_pin`): committed values come through the reader protocol from then on, not from the ring.
- **Limits and refusals.** The base may fill at most half of the forked reader's overlay today (`D3R_AN`
  65,536 accounts, `D3R_SN` 262,144 slots; past it the claim exits 84), so the worker side sizes it for a
  whole path of verify blocks. A worker that cannot answer `has_storage` exactly exits 82: the verifier then
  runs that transaction itself (or the block in its own process).
- **Workers do not warm L.** Their reads never insert into the record table, so L's replay check
  (`exec_par_trust` / `exec_par_commit`) reads the same keys again and takes the miss path unless the block-begin prefetch
  (`d3pf_block` at `bk_state_begin_block`) made them resident. The A/B counts L's execution-time store reads beside
  the merge's us/tx.
- **What a pin costs.** Each worker holds a v2 reader slot (8 of `V2E_SLOTS` = 64 for 8 workers, beside
  r3's workers, the build child, the mempool process and the nonce builder). The v2 pages a pinned view
  can still read are not freed after a merge, so disk and page cache grow while a pin is old. Eviction in
  the record table is not held back: its limit follows the stager's view, and lagging readers do not move
  it. The rule: re-pin at every hand-off (once a block), so no pin outlives a block or two.

### 8.2 The merge into r3 and the stager

- **Verifier workers.** The verifier stays the only writer: it replays the workers' records into disk3's
  open block through the same write calls a sequential import makes, so r3 gets one stream (the
  verifier's, `R3Prod`), the stager one entry per committed block, roots and verdicts are the sequential
  ones by construction, and a worker that read a stale value only costs a re-execution. **The replay is
  serial on L and must be measured:** each write is a record-table probe and a version (`d3s_aput` /
  `d3s_sput`, about 0.3-0.5 us), so ~24k writes a block cost 7-12 ms on the serial thread, which can eat
  most of what the workers save. The A/B reports merge us/tx on L beside the verify time. If the merge
  dominates, the fix is the xe route below (workers emit write-set ranges, `d3_block_ws` registers them in
  O(1), the stager builds from them), not a faster replay into the record table.
- **xe's shards.** One producer still: the shards publish only to their own xq rings, and L merges them
  into the block's write-set range (W2's merge in front of r3: one entry per key, so no ordering across
  shards is needed). L then streams the range into r3 (`d3_r3_range`, `xc_block`) and hands it to the
  stager at commit (`d3_commit`). If L's publish of ~10 ns per entry shows in a profile, r3's workers can
  read the range and key table directly, partitioned by the nibble each slot entry carries in word 0 (its
  trie key's first nibble, xe_state_iface.md), which is also what lets several producers share r3 without a merge.

### 8.3 Replacing the veto

`if_par_veto` stays a per-process flag, but disk3 lifts it per fork:

- A fork that armed and claimed a reader slot (the build child today, verifier workers next) may read the
  state as a forked reader. Every other forked process still halts at its first state read (92) before it
  touches the table, so the guard against a racing writer stays.
- Workers never write disk3 and never publish to r3: they return records to L. `V3Own` halts a
  worker's table write (92) and `R3Prod` its publish (100). Their open block is private (the forked reader's journal), `ovl_commit`,
  `ovl_seal` of a shared slot, `bk_state_commit` and `state_root` stay refused (93 / unavailable),
  and the r3 producer token cannot cross the fork (118, exit 100).
- The verifier forks workers only for a block whose parent it can describe to them (the head, a kept slot
  or an exportable path) and imports it alone otherwise, as it does today.

### 8.4 What is built and what is not

| piece | state |
|---|---|
| forked reader protocol, epochs, xe-owned misses | on main (disk3.md 3.1, section 13) |
| one claimed child with a path base, stager ring as mirror | on main for the build child (`d3c_*`, disk3.md section 12) |
| N claimed workers, slots per worker, the veto lifted for them | store side on main (W1: `d3w_reserve`, `d3w_hand`, `d3w_arm` / `d3w_claim`, session D3wKid, the kill rule; disk3.md section 14); the import / vpx glue and the merge by W8 (`if_par_veto == 1 && d3w_ok() == 0`) |
| persistent workers following the stager ring | store side on main (W1: `d3w_arm0` / `d3w_claim0`, then `d3w_hand_of`, `d3w_begin` / `d3w_end` per block, the ring and the export checked after every read; disk3.md section 14); vpx's hand-off over them instead of `ovl_mirror` (W8) |
| xe's shard merge and one r3 producer | on main for xe (`xw_take`, xq rings); its disk3 side is the seam (sections 2 to 4) |

xe's own verify path still needs:

| piece | owner |
|---|---|
| a kid per balance cell; shards' slices as kid entries with old values; the verify driver (block to records, segment split, fill pass, root compare, the reject path) | xe |
| node verification routed to xe under `D3_XE=1` | W8 with xe |
| `d3_block_ws` by a digest index (today a scan of the 1,040 pending slots, 372,646 instructions); `d3_fill_ahead` fed by a forked reader so L reads no device; the reject path in tests/node/state_disk3/xe.sh | W1 |
| the seam streaming through xe_r3.tl (`xr3_part` / `xr3_block`) instead of an `r3_slot` per entry | W1 with W2 |

The verifier-worker path is what W7's verify profile asks for: TL_PAR's veto is why disk3 verifies
sequentially today (verify execution 14.8 us/tx against the builder's 11.1 on the AWS matrix).

## 9. Open

- r3 reading the ring and key table directly instead of an `r3_slot` per entry from L: W2's option if L's
  ~10 ns per entry shows in a profile.
- The first xe-over-disk3 node run waits on xe's executor (`xe_par_block` / `xe_ser_block`) and builder.
- Account-field writes stay in the general tier on L; the hot shape writes SLOT entries only.
