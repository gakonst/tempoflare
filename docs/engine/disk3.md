# disk3: the layer-2 backend over a resident record table

Owner: W1 (engine swarm). Status: M2a (5b9b57cf): roots through
W2's r3 by default with finalization taking r3's roots and bucket records (section 4), admission prefetch on
in v2 bundles (section 5), the expiring-nonce ring resident; matches STATE_FILES=full root for root
(tests/node/state_disk3). Numbers from the hosted Hand are smoke only.

## 1. Where it plugs in

disk2 plugs in at layer 4 (`st_back` under store/state.tl and node/state_full.tl), so every read pays
exec's table miss, then state.tl's hash probe and journal (a second copy of exec's tables), then
`st_back`; every write is listed again (ST_BK_DIRTY_*) and staged again at the root. disk3 defines the
backend itself (docs/engine/integration_map.md 1.2's symbol set) and links neither store/state.tl,
node/state_full.tl nor store/mpt_mem.tl:

| File | What |
|---|---|
| src-tl/store/v3_rt.tl | the record table (`v3t_*`, checked): entries, versions, overlay slots, journal, eviction |
| src-tl/node/state_disk3.tl | the backend (`bk_state_*`, `state_root`, `ovl_*`, checkpoints, genesis, store open; checked) |
| src-tl/node/state_disk3_r3.tl | roots through W2's r3 with TL_D3_R3=1 (`d3s_*`, checked; section 4) |
| src-tl/node/state_disk3_pipe.tl | the pipelined node's store interface, `pp_st_*` (`d3p_*`, checked; section 10) |
| src-tl/node/state_disk3_stx.tl | the stager: a forked process that owns datadir v2 with TL_D3_STX=1 (`d3x_*`, checked; section 11) |
| src-tl/store/v3_r3p.tl | r3's provider over datadir v2 (`v3p_*`, checked; section 4) |
| src-tl/node/state_disk3_kid.tl | the forked build child's store side: arm, claim, base preload, ovl_dump/ovl_load (`d3c_*`, checked; section 12) |
| src-tl/node/state_disk3_par.tl | verifier workers' store side: N reader slots, hands (the path's base), claims, per-block begin/end for persistent workers, the kill rule (`d3w_*`, checked; section 14) |
| src-tl/node/state_disk3_xe.tl | the cold tier of the execution engine xe: fills, hand-backs, r3 streaming, block ranges to the stager (`d3_*`, `xc_*`, checked; section 13, [state_iface.md](state_iface.md)) |
| src-tl/node/state_disk3_stub.tl | the rest of the validator's symbol set, stubbed (section 6) |
| src-tl/node/rpc_proof_disk3.tl | eth_getProof unavailable (section 6) |
| node/sources.sh `STATE_FILES=disk3` | v2's store files + v3_rt.tl + the backend; mpt.tl first, as disk2 |

The store is datadir v2 as is (Store Format 3, state.v2, its WAL, delta layers, merger and import), so the
V2 datadir tool imports for disk3 too.

## 2. The record table (store/v3_rt.tl)

- **Entries**, one per account (224 B) or slot (160 B), in MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE
  slabs mapped before anything forks (MADV_HUGEPAGE asked for, but shared anonymous memory is shmem, which
  the kernel backs with huge pages only under transparent_hugepage/shmem_enabled, "never" on the bench
  box: docs/PERF.md's THP rows), found through bucketized cuckoo indexes (below: "The index") of
  `tag << 32 | entry` cells keyed by a seeded hash (below, "Seed and overflow") of the RAW key (addr20; addr20 + slot32): a hot
  read computes no keccak. Each entry caches keccak(addr) / keccak(slot) once computed (staging, W2).
- Each entry holds the **committed** value (the finalized store's) or an **absent** mark (a negative cache:
  an absent key is read from the store once), the account's storage emptiness (from the stored storage
  root; a slot of an account with empty stored storage is never read from the store), and the head of a
  **version chain** (newest first).
- **Pending blocks are overlay slots** (0..1039), each with a parent slot (V3T_NONE: the committed head).
  The open block is a slot too. A version is (slot, write position, value); the open block updates its own
  version in place and journals every write (`v3t_checkpoint`, `v3t_revert`).
- **A read** takes the newest version whose slot is on the current path (`v3t_on`, a mark per slot), else
  the committed value: one probe and one load when the entry has no versions, the common case after
  finality. Positioning (`v3t_position`) only moves path marks: switching forks writes no record (node/
  state_full.tl writes every record of every switched block back and forth).
- **Destroys**: an account version carries a wipe mark (the write position of its block's last destroy). A
  slot reads its newest visible version only when written after the account's newest visible wipe, else
  zero. Write positions only grow and a block opens after its parent sealed, so positions order writes
  along any path. A committed wipe zeroes the committed value of every slot entry of the account (a scan
  of the slot slab, only when it has slot entries). Slot reads look at the account only while some live
  version carries a wipe (`v3t_nwipe`).
- **Seal** keeps the open slot; **drop** unlinks a slot's versions and its descendants'; **commit**
  (`v3t_commit1`, a child of the head) collapses its versions into the committed values, re-parents its
  children to the head and drops every other subtree of the head. Slot versions are collapsed, unlinked
  and freed in one walk, the next version's entry asked for ahead and an account's storage mark written
  once per run of its slots (TL_D3_CFUSE=0: the two walks before; xe over disk3 on the bench box, 150k
  offered at 10 GiB, N=3: `d3s_commit1` 0.38 -> 0.20 us/tx on L).
- **Eviction**: CLOCK over clean entries only (no version; an account no slot entry names), between
  blocks, down to TL_V3_RT_MIB (default 8192 MiB, or under a memory cgroup a sixth of its memory.max
  when less, at least 1024: 4096 at MEM_CAP=24G, read at open from /proc/self/cgroup, node/state_disk3.tl
  d3_env_mib; 1/8 accounts, 7/8 slots). The budget is soft: the hard cap
  is 3/4 of the index cells (at least 2^20 of each kind). A pass walks the over-budget kind's slab at
  most twice (the first round clears reference marks) and walks past pinned entries: a version, the xe
  mark, a stamp at the stager's limit (`v3t_evict_lim`), or, for an account, slot entries naming it. The
  latest pass's pinned entries, each counted once, go on the memory line. A pass that ends over budget
  left only pinned entries and ones referenced since, so the idle pass (`v3t_evict_idle`, d3_idle's)
  skips while the epoch, the limit, xe's hand-backs, the versions, the entry counts and the budgets are
  what they were after it, rather than walking both rounds again between every two blocks; a hit's
  reference mark is not in that signature, so such an entry waits for the next commit's pass. Nothing
  holds the block path back over budget: the table's only pinned growth is the open and sealed blocks'
  versions, xe's marked entries and the stager's lag, which d3_idle already moves on (`d3x_advance`)
  before a second pass, and past the hard cap a fill halts (exit 95).
- **No first-touch faults on the block path** (`v3t_populate`, `v3t_ahead`). On 4 KiB shmem pages every
  first touch of a page is a fault that zeroes it, and a fresh slot entry touches a random page of the
  index (1 GiB of cells at the default budget) and the next page of its slab: W5's bench-box profile had
  the expiring-nonce mark's misses dominated by those faults in `v3t_sfind`. `v3t_init` (the owner,
  before anything forks, so the pages are in the owner's page tables) populates both indexes whole (the
  cells the budget sized: `acap` and `scap` × 8 bytes), the header and the journal's first 16 MiB with
  MADV_POPULATE_WRITE (Linux 5.14; on an older kernel one word per page is written with its own value),
  and `v3t_ahead` keeps each slab a window ahead of its high-water mark present (64 MiB of slot entries,
  16 MiB of accounts and of each version slab; topped up when less than half a window is left), at
  `v3t_init` and between blocks (`d3_idle`). TL_V3_RT_POP=0 turns it off (A/B). TL_V3_RT_POP=2 (default 1,
  until a box A/B) also populates the account and slot slabs to their budgets at the open, `v3t_pop_budget`
  (at the default budget most of the 10 GiB: the bytes the table is evicted back to anyway), so the
  windows are not topped up between blocks, on L, until the table outgrows its budget; the L line's
  pop_mib= counts the MiB populated so far. Hand smoke
  (tests/node/state_disk3/nonce_bench.sh, 100k-hash ring, 40 blocks of 2,000 marks, default budget, N=3
  interleaved): the validator's minor faults during the marks 3,973 per block -> 2, execution 22.1-31.0
  -> 16.1-16.2 µs per mark (the marks read seen[new] from the store here: no side table).
- **A probe's cost** (store/drivers/v3_rt_bench.tl; this Hand, a VM whose TLB misses cost more than the
  box's, 2-4M slot entries of 16 owners, ratios only; measured on the linear-probing index before "The
  index" below): a hit is two dependent misses, the home index cell and
  then the entry, 326-475 ns; a miss is one, 128-245 ns (the cell's tag rejects every other key's cell
  without touching its entry); a batched hit (`v3t_sfind_many`, groups of 16) 118-188 ns; a
  cached table (4,096 entries) 22-67 ns a hit, so the table's cost is its misses, not its code. A key cannot
  be checked and read in one line: an entry's key and value are 84 bytes, and a fingerprint in the cell would
  only be a hint, so a hit keeps its two misses unless its probe is batched (`v3t_sfind_many`,
  `v3t_shome` / `v3t_swent`) or the cells are on huge pages (below).
- **The probe's machine code** (d3probe, 2026-11-28; on the linear-probing index, before "The index"
  below). `v3t_sfind`, `v3t_afind`, the fill walks
  (`v3t_sslot`, `v3t_aslot`) and the batched probes' warming loads read the index and slab straight from
  their span globals (`v3t_six`, `v3t_aix`, `v3t_sslab`, `v3t_aslab`: one `v3t_shm` of a constant size each,
  docs/ARCHITECTURE.md "Span globals"): the cell index is masked to the index's largest size
  (`i & (cap - 1) & (V3T_SIXMAX - 1)`: the second mask changes nothing, since cap is a power of two at most
  that, but bounds it for the checker), the entry index is guarded once (1..V3T_SMAX, else the halt the
  accessor made), and the key's words are loaded once, before the walk. The checker proves every load,
  so tl0c emits no bounds or halting check for them: the accessors `v3t_sixc` / `v3t_s` / `v3t_r` and
  `mpt_sl` each carried their own (about 40 instructions a cell and again per key compare). An address's
  last four bytes are read as `load64(addr + 12) >> 32` instead of `pf_r32(addr, 20, 16)`, whose inlined
  body tl0c does not fold for constant arguments (both its branches, ~40 instructions, ran every
  hash). Instructions per probe (perf stat instructions:u over 1M and 3M probes of the bench's
  single-loop mode, 200k entries, the key's own making subtracted): hit 460 -> 265, miss 470 -> 274,
  batched hit (`v3t_sfind_many`) 880 -> 570. Cache-resident time (4,096 entries): hit 108-152 -> 53-75
  ns, miss 77-119 -> 19-29 ns; at 2M entries the walk is DRAM-bound and this Hand's load (12) hides it.
  What tl0c still emits on the hit path (the compiler's work, not this file's): an overflow trap
  (`add $k; jb`) on every proven in-span address (26 in `v3t_sfind`, where `[reg + disp]` would do);
  expression temporaries through push and pop and every let in the frame (54 frame references), with
  globals reloaded at each use; no constant folding of an inlined helper's branches; every call's
  prologue saving eight registers and the call-depth count (about 20 instructions, paid for
  `v3t_shash`'s call); the loop's fuel counter in memory. A hit stays two dependent loads (the cell
  names the entry); the entry's seven key words are independent loads off one base.
- **The index: bucketized cuckoo hashing** (W1 v3idx, 2026-11-29; store/v3_rt.tl, the comment above
  `v3t_tag`). It replaced linear probing, whose probes were bounded only by a probe limit of 1,024 cells
  (`@insns` `v3t_sfind` 175,300, `v3t_afind` 135,287 on main before it), so a probe's static bound was ~600x
  its cost. Each index's cells (cap, a power of two; the same memory as before) are cap / 8 buckets of one
  64-byte line: cell 0 the header (bytes 0-6 the fingerprints of lanes 1-7, 7 bits of the tag with bit 7
  set, 0 an empty lane; byte 7 the spill count: keys of this home living in their other bucket, sticky at
  255), lanes 1-7 `tag << 32 | V3T_CALT | entry` (the tag the hash's high 32 bits with bit 31 set, never
  0; V3T_CALT, bit 31, a cell in its key's other bucket). A key lives in its home (the hash's low bits) or
  its other bucket (`v3t_alt`: the home xor an odd offset from the tag alone, partial-key cuckoo hashing,
  so a cell moves without reading its entry). No bucket holds two cells of one tag: a fill takes the other
  bucket then, and takes an overflow cell (below, "Seed and overflow") when both hold one or no move path
  frees a lane. So a probe reads at most two buckets and compares at most one entry's key in each, by
  construction, then the overflow only while it holds entries: the home's header, the lanes
  whose fingerprint matches by word ops (`v3t_lcand`: their cells' tags, all in the one line), one entry;
  the other bucket only when the home's spill count is not 0 (a miss of a key whose home spilled nothing
  reads one line). `@insns` in the disk3 validator's builds (disk3, PIPE_PROPOSE, D3_XE=1 and D3_XE with
  PIPE_PROPOSE all alike; v3idx2, 2026-11-30): `v3t_sfind` 5,661 and `v3t_afind` 3,961 (175,300 and 135,287 on
  main before, bounds 95,152 and 68,770 there), of which the overflow walk (`v3t_sfind_st` /
  `v3t_afind_st`: V3T_STP = 64 cells, about 75 / 52 instructions a cell) is 4,847 / 3,311 and the two buckets
  the rest (~810 / ~650, the shash's 96 included); the fill's search without moves `v3t_ix_free` 1,343 (the linear
  walks `v3t_sslot` / `v3t_aslot` were 26,672). The overflow's share is its 64-cell probe: a probe of it costs
  nothing while it is empty (one compare of its count). A fill takes
  the home's first free lane, else the other bucket's (the home's spill count one more first), else frees
  one by moving cells along a breadth-first path (`v3t_ix_move`: the first 16 nodes expanded, so at most
  two moves from the key's two buckets, three from one), the path's last cell first, so every key stays in
  some cell all along, inside the index's **move sequence** (header word 16, odd while cells move; it was
  eviction's, whose backward shift moved cells): a lagging forked reader (`v3t_rd_lag_ok`) probes only
  while it is even and unchanged, since a reader that read a header before a move may miss its key, as a
  backward shift could hide one. A delete (eviction) clears its lane's fingerprint, then the cell, and
  moves nothing, so eviction no longer touches the sequence. The hard cap stays 3/4 of the cells (6/7 of
  the lanes). v3_rt_bench mode 8 at 2^24 cells filled to the cap (12,582,912 entries): no fill refused,
  11.8% of the keys in their other bucket, 33.6% of the buckets with a spill count, 3.8% of the fills moved
  cells (478,558 fills, 478,949 cells: nearly every path one move); buckets by lanes used 0-7: 1,808,
  12,406, 43,830, 103,460, 183,146, 260,265, 307,102, 1,185,135. The linear-probing index there: farthest
  cell 216 from its home. Simulated (2^24 cells, the same hash mix): linear probing's farthest cell 13 /
  53 / 211 / 1,444 at loads 1/4 / 1/2 / 3/4 / 9/10, Robin Hood's 6 / 10 / 25 / 62; either bounded by a
  limit of twice that walks ~150 static instructions a cell (at a 1/2 cap: ~16,000 and ~3,000), and Robin
  Hood moves cells on most fills, so the cuckoo index won. instructions:u per probe (v3_rt_bench modes 1, 3
  and 4 slots, 5 and 6 accounts, the keys' making (modes 2, 7) subtracted, the difference of 1M and 3M
  probes, table MiB 64: 1,048,576 cells; N 262,144 / 524,288 / 786,000 for 1/4 / 1/2 / 3/4 of the cells;
  this Hand, perf_event instructions:u; v3idx2, both over main's seeded hash and overflow), linear probing
  -> cuckoo: slot hit 214 -> 248, 222 -> 248, 246 -> 252; slot miss 228 -> 236, 254 -> 237, 402 -> 250;
  account hit 132 -> 165, 139 -> 166, 165 -> 170; account miss 158 -> 171, 184 -> 173, 328 -> 186;
  batched hit (`v3t_sfind_many`, per key with its making) 649 -> 726, 656 -> 728, 680 -> 737; a fill
  (a miss, then `v3t_sfill`, the key's making included) 1,732 -> 1,861 filling to 1/2, 1,804 -> 2,120
  from 1/2 to 3/4 (keys in their other bucket and moves). The cost no longer
  depends on the load; a hit at low load pays ~26-34 more for the header and fingerprint step (tl0c's
  codegen: the gaps above). `v3t_shome_h` / `v3t_ahome_h` (the batched probes', the nonce feeder's and
  `v3t_sprefetch`'s warming load: every caller that warms ahead of a probe goes through them) read the
  home's header, prefetch the other bucket's line only when the home's spill count is not 0, and return
  the home's first fingerprint-matching cell, so `v3t_swent` warms the key's entry rather than the home
  cell's: `@insns` 90 (was 31, one cell load; now the header, the fingerprint match, the cell and the
  conditional prefetch), and `v3t_bwarm` 4,476 (was 4,213: its 16 keys each through `v3t_shome_h`), both
  up against the ratchet because the warming load now does the probe's first step.
  tests/store/v3_rt.sh checks each tiny index's structure at every full check (kind 31, `v3t_ix_bad`:
  every cell in its key's home or other bucket, the fingerprints and the spill counts), runs seeds with
  fills limited to 6 lanes a bucket (cells move) alone and under both readers, sends fills at 2 lanes to the
  overflow (every run passes, alone and under both readers), catches canary 15 (a move keeps its cell's flag and spill count) by a probe's wrong
  answer, runs its directed reads 0 and 5 on a fill's move (section 8), and checks at every resident
  probe that a fill of the key answers its entry (kind 35, bugrev/v3t_ovf_hit_miss: a probe that found its
  key in the overflow had left its miss recorded, so the next fill of that key made a second entry). The
  version walks
  (`v3t_avis`, `v3t_svis`,
  `v3t_awipe`, so `v3t_aget`, `v3t_aexists`, `v3t_sget`) are bounded by V3T_OV: a key has at
  most one version per live overlay slot, and `v3t_begin` refuses a block when all V3T_OV are taken
  (d3_begin answers IF_INVALID). A lower cap would refuse blocks whenever finality lags that many
  (state_full.tl keeps 1,024 overlays too), so it stays. The leaves carry `@insns` at today's static
  bound (a ratchet that only goes down): `st_seed_mix` 26, `v3t_ahash` 53, `v3t_shash` 102 (57 and 97 before the keyed hash), `v3t_mum` 23,
  `v3t_cp20` 42, `v3t_shome_h` / `v3t_ahome_h` 90, `v3t_swent` 34, `v3t_bwarm` 4,476,
  `v3t_avis` / `v3t_svis` 87,434, `v3t_aexists` 87,563, `v3t_aget` 88,709, `v3t_awipe` 123,839,
  `v3t_sget` 211,907. Targets: 60-80 instructions a probe once tl0c's codegen gaps above close, ~30 a
  hash, ~40 a one- or two-version walk.
- **Seed and overflow** (W1, 2026-11-29; over the cuckoo index v3idx2, 2026-11-30). The index hash is keyed
  by a per-process seed (store/seed.tl `st_seed64`, drawn from the kernel before the owner forks; header word
  40), and a fill both of whose buckets are refused (both hold a cell of its tag, or no move path frees a
  lane: `v3t_ix_slot`) takes a cell in a small per-index overflow table (`v3t_st_*`, 4,096 cells, linear
  probes of at most 64 from an independent home, cells `tag << 32 | entry` as a lane's) that every probe,
  forked readers' included, checks after both buckets miss while it holds entries (header words 48 / 56 for
  the readers); a fill's cell number carries bit 63 (V3T_STBIT) when it is an overflow cell. Eviction's
  delete falls through to `v3t_st_del`'s backward shift, inside the move sequence (header word 16), since
  a shift can hide a key from a lagging reader's walk. `v3t_stat` 8-11 count overflow entries and the fills
  that took one, 16-18 the fills that moved cells, the cells moved and the keys in their other bucket. At
  2^24 cells filled to the cap no fill reaches it; tests reach it through fills limited to 2 lanes a
  bucket (tests/store/v3_rt.sh).
- **A fill probes once** (d3probe, 2026-11-28). A probe that misses records the key, its hash, its home's
  header (on the linear-probing index: the empty cell that ended its walk) and the index's generation
  (`v3t_ixg`, one more at every index cell written: fills, moves and eviction's deletes); `v3t_sfill`,
  `v3t_sfill_h`, `v3t_sfill1` and `v3t_afill` take the home's first free lane from that header
  (`v3t_mcell`, when the home holds no cell of the key's tag) when the key and generation are still the
  same (no cell changed since, so the key is still absent and the lane still free), and otherwise
  `v3t_ix_slot` chooses. d3_slot's and d3_acct's miss
  paths and the nonce feeder's inserts went from three walks of the key's cells to one. Bench fill (2M
  entries, N=3 interleaved): 327-430 -> 334-377 ns. tests/store/v3_rt.sh fills after another key's probe a
  quarter of the time, and canary 10 (a fill trusts a stale miss) is caught. A direct-mapped memo of
  recent cells probed before the index was tried and dropped: once 64 MiB of other writes passed between a
  key's read and its next probe (a block's write-back), its lines were as cold as the index's (bench wb:
  373-402 ns against 384-423).
- **Huge pages** would take the index's TLB misses away (docs/engine/microbench.md: 113-116 ns a dependent
  miss on THP against 139-141 without), but shared anonymous memory is shmem, and the box runs with
  shmem_enabled=never; this Hand has no hugetlb pool either (HugePages_Total 0). What a bundle would need:
  `sysctl vm.nr_hugepages` of at least the indexes' cells x 8 bytes / 2 MiB before the node starts (512 at
  the default budget's 1 GiB slot index, 64 for the account index) and the two indexes mapped
  MAP_SHARED | MAP_ANONYMOUS | MAP_HUGETLB and populated whole at `v3t_init` (a populate that fails maps them
  as now). hugetlb pages are not charged to the memory cgroup, so a MEM_CAP run would then hold ~1.1 GiB
  outside its cap: the A/B has to say so. Not built.
- Checked tl0: every region is a span global of constant size read through halting accessors; two
  `@trusted` functions (`v3t_shm`, the mapping; `v3t_madv_pop`, the populate).

## 3. The backend (node/state_disk3.tl)

- **Reads**: the entry of the raw key, filled from v2 (`v2_account`, `v2_slot`, `v2_code`) on a miss.
- **Writes**: store/state.tl's semantics one for one: an sstore of the value it holds is nothing, one to an
  absent account makes it (st_touch); set_account keeps the TIP-1108 commitment; set_code and
  set_config_commitment touch; a destroy is a wipe (no slot preimages needed, unlike disk2's exit 97).
- **Blocks**: `bk_state_begin_block` opens a slot on the current position, checking the parent root (the
  state-bloat alias of node/state_full.tl for block 1); stacked calls share the slot, each checking its
  parent root; `bk_state_abort` drops it; `bk_state_commit` seals it and commits the path to it.
- **Overlays**: node/state_full.tl's header semantics (ovl_head/open/seal/drop/commit/home/has/nth/max/on).
  ovl_commit(d) takes the path's slots oldest first: positions at the slot, stages its writes into v2
  (`v2_del_account_h` for a wipe, `v2_put_account_h`, `v2_put_slot_hh` with the cached hashes,
  `v2_put_code` for a code no finalized block holds), `v2_finalize` (WAL record, fdatasync on the syncer,
  a delta layer, the forked merger), then collapses it.
- **Roots** (`state_root`): cached until a write or a move; a sealed slot keeps the root it was sealed
  with, the head is `v2_root`; otherwise the W2 seam below.
- **One root per block**: v2's kept layers mirror a chain of sealed slots from the head (`d3_kept`). A root
  stages only the path's slots above the kept ones on the path (kept layers off the path, another fork's,
  are popped first); a seal whose root was the one staged, over a fully kept path and with no destroy
  (v2 keeps no wipe), keeps its batch (`v2_keep_root`; a block that wrote nothing keeps an empty one), and
  its commit is `v2_finalize_kept`: no staging and no root. A commit whose slot is not the bottom kept
  one drops the kept layers (another fork's) and finalizes from staging. Fills stay right over kept
  layers: a key in a kept layer is always resident with a version, so v2 reads only ever answer
  non-resident keys, which no kept layer holds; the stored-storage check reads the finalized account
  (`v2_account_fin`) and pops kept layers before it lists the stored slots.
- **has_storage** (EIP-7610): the path's pending slots of the account (any non-zero answers 1), a visible
  wipe (0), the stored storage root's emptiness, and only when pending writes zeroed some stored slots, the
  store's slots compared by hashed key (`v2_next_hs`): no preimages needed.
- **Genesis**: A/S lines before the F line are kept only to root the alloc (store/state_root.tl from
  scratch: the root block 0's header carries); the store holds the genesis state (as in disk2, whose
  `sb_store_load` drops them). A disk3 node without an F line stops (exit 89).
- **Fork safety**: the table is shared memory with one writer; a state write in another process
  (`d3_owner` at begin_block, ovl_open, commits) halts with exit 93. r3's rings have one producer too:
  a forked process that reaches a stream (`d3s_*`, `v3p_catchup`) halts in `r3_prod` before it writes a
  record or a head (exit 100, naming the `D3S_P_*` site; docs/engine/r3.md "One producer"). With r3 up,
  every write wrapper (`d3s_aput`, `d3s_sput`, `d3s_akill`, `d3s_revert`, `d3s_abort`, `d3s_drop`,
  `d3s_commit1`) checks r3's handle first (`d3s_own`: one load, 0 in every forked child), so a forked
  process halts (93) before its first write to the table: TL_PAR's per-block workers (node/import.tl
  `imp_px_start`), forked with the block open, executed their share of it through `bk_state_*`, wrote the
  parent's open slot and then r3's ring heads (the R3_E_SEQ stop, exit 74, of 2026-11-27). The store's
  open now vetoes them (`if_par_veto`, node/state_disk3.tl `sb_store_load`, set again at each
  `begin_block` since the follower's front clears it): with TL_PAR or TL_PARX's run-ahead set, every
  block runs in the validator's process. The same veto keeps the speculative build in it
  (node/propose.tl `pr_fork` builds with `pr_sp_build`, as "P 1" does): with "P 2" its forked child
  classified the pool through `bk_state_*` and halted (92) at every view.
- **Reads in a forked process** (one writer, by construction): a read is a write here too. A miss fills
  the shared table (`v3t_afill`, `v3t_sfill`, `v3t_sfill_h`) and a code miss appends to the shared code
  cache (`d3_cadd`), and every hit sets its entry's referenced bit in the seqlock word (`v3t_aget`,
  `v3t_sget`), so a forked child's read raced the owner's inserts, eviction and commits. The owner is
  the process that mapped the table: its handle is word 0 of a private page `v3t_init` maps with
  MADV_WIPEONFORK (`v3t_wof`), zero-filled in every child of fork(2) or clone(2) without CLONE_VM, with
  nothing run at any fork site. Every function of store/v3_rt.tl that writes a shared word takes a
  `V3Own` (`unit V3Own = v3t_own until fork`: a token made before a fork and read after it is tl0c 118):
  the inserts, the open block's writes (`v3t_aput`, `v3t_sput`, `v3t_akill`), `v3t_revert`,
  `v3t_abort`, `v3t_drop`, `v3t_commit1`, `v3t_evict`, `v3t_evict_lim`, `v3t_stamp`,
  `v3t_aset_srne`, `v3t_store_ahead` and the helpers under them. Only `v3t_own(site)` makes one, after it reads the handle (one load per call, no
  system call); in a child it halts (exit 92, `v3_rt: a write outside the table's owner (forked), site
  S`, the `D3_O_*` sites: 1 d3_acct's miss, 2 d3_slot's, 3 d3_code_get's, 4 bk_state_set_code, 5 and 6
  the prefetch's fills, 7 the nonce feeder's adopt, 8-10 `d3s_aput`, `d3s_sput`, `d3s_akill`, 11-14
  `d3s_revert`, `d3s_abort`, `d3s_drop`, `d3s_commit1`, 15 `d3_evict_idle`, 16 `v3t_aset_srne`'s
  caller, 17 `v3t_store_ahead`'s, 18 `v3t_stamp`'s (staging's dedup), 19 `v3t_evict_lim`'s (the
  stager's view), 20 the build child's export (`d3c_export`), 21 a loaded write set's code (`ovl_load`)). `d3s_own` (93 with r3 up) and `d3_owner` (93, by pid) stay as
  the run-time backstop. What takes no token writes only the process's own words (`v3t_position`,
  `v3t_begin`, `v3t_seal`, `v3t_veil`), a hit's referenced bit (`v3t_aget`, `v3t_sget`, behind
  `d3_rd`) or is called from the stager (node/state_disk3_stx.tl: staging's dedup stamp `v3t_stamp`, eviction's
  published limit `v3t_evict_lim`). Above that, every state call dispatches through `d3_rd`
  (`bk_state_*`, `state_checkpoint`, `state_revert`, `state_root`, the prefetch's `d3pf_amay`): the owner
  (`v3t_isown`, one load, where st_fork_rd's load was) runs the backend; a forked process reads as a
  forked reader (section 3.1: committed values, misses through its reader slot, never inserting) only
  when it holds the v2 reader slot reserved for it, word 8 of its own copy of the page
  (`v3t_rdhold_set`, so its children do not: the split mempool process, and a build child armed
  with `d3c_arm` that claims with `d3c_claim`, section 12), and any other forked process (a speculative build
  child that did not claim, a recovery, parallel or verifier worker, a front worker, the mempool process's own children)
  halts there (exit 92, `state_disk3: a forked process read the state with no reader slot: pid P`)
  before it touches the table. store/drivers/v3_rt_fork.tl (tests/store/v3_rt.sh) and
  bugrev/v3_fork_fill, bugrev/v3_own_token, bugrev/v3_own_write keep it so.
- Exits: 89 no store, 90 + rc % 10 a store call failed, 92 a forked process at the table (a read with no
  reader slot, or an insert), 93 a forked writer, 100 a forked process's r3 stream, 95 a table full, 96 a
  code past 16 MiB, 97 a storage check that needs slot preimages (unused now: hashed keys answer it).

## 3.1 Forked readers and the split mempool process (TL_SPLITVAL)

**The protocol** (store/v3_rt.tl, `v3t_rd_*`): a process forked after `v3t_init` reads COMMITTED values
only, never a version, and never writes.

- Each entry's word 0 is its seqlock and its flags: bits 0-2 the flags, bit 3 busy (the owner is changing
  the committed value or reusing the entry), bits 4-27 a change count, bits 28-63 the entry's **stamp**:
  the epoch (commits so far) at which its committed value last changed. A fill stamps the store's epoch.
  Writers: fills (`v3t_afill`/`v3t_sfill`), `v3t_commit1`'s collapses and wipe scans (stamp = the epoch
  the commit makes), `v3t_aset_srne` (count only), eviction and reuse (count only; a reused entry keeps
  counting, so a reader holding its old index sees the change).
- A shared header publishes the table's epoch after each commit and the **store's epoch**, raised by
  `v3t_store_ahead` right before `v2_finalize` / `v2_finalize_kept`: the store runs one block ahead of
  the table only between the two.
- A reader pins an epoch E (`v3t_rd_epoch`) and takes a resident value only when the word was even and
  unchanged around the copy, the key matched inside it, and the stamp is at most E (2: the view is too
  old, pin a newer one; 3: torn, read again). A key not found is read from the store through a v2 reader
  view taken **after** pinning E, of the finalized layers only (`v2e_finonly`), and holds at E exactly
  when the store's epoch is still E after the read (`v3t_rd_miss_ok`). A miss never trusts the index:
  a fill's move can hide a resident key from a probe, and a committed destroy changes slots
  that were never resident (the reader DST found that first version of the rule wrong: section 8).

**The mempool process** (node/state_disk3_rd.tl, `d3r_*`): with TL_SPLITVAL=1, `sb_store_load`
reserves a v2 reader slot (`v2e_reserve`) and sets `st_fork_rd` 1, so node/spv.tl forks the mempool
process, which sets `st_fork_rd` 3 and claims the slot (`d3_rd`: `d3r_start`, then
`v3t_rdhold_set`) at its first state call or at `mm_fork_idle(1)`, which node/val_harness.tl calls before
it forks its own RPC front workers and sender recovery workers: they inherit no claim (their copy of the
page is zero), so one that reads the state halts (92) instead of sharing the slot. Every `bk_state_*`,
`state_checkpoint`/`state_revert` and `state_root` then dispatches to `d3r_*` (`d3_rd`): reads are the committed values above (misses through
node/state_disk2_rd.tl's `sd2r_*` on the reserved slot, its view moved whenever the pinned epoch moves),
and the blocks admission opens (node/rpc_pool.tl `pl_exec`, eth_call) write a private overlay with a
journal, cleared at abort; a commit halts (93), a root answers unavailable. Codes: the node's code cache
is shared now (`d3_cb` mapped with `v3t_shm`; an entry is written before its index cell and never
changes), then codes set in the process, then the store. Each block pins the newest epoch and a read whose
value is newer pins the newer one, so every value read is the committed value at the view it was read at
and views only move forward.

It replays nothing: the state stream (`ovl_mirror2*`, here) carries only the committed blocks (op 6,
`spv_post_block`), posted after `ovl_commit` committed them in the table (node/voter.tl `vt_fin_ovl`), so
the pool reclassifies on the block's state. has_storage over private writes that zeroed stored slots
answers 1 without listing the store (`d3r_n_hs1`; only admission's simulated CREATEs ask).

**No union in forked readers.** Every forked reader (the split mempool process, the build child,
verifier workers, xe's readers) takes its store view without the layers' union (store/v2_delta.tl
`v2l_rd_scan`, set in node/state_disk3_rd.tl `d3r_start`; TL_D3R_SCAN=0 keeps the union): a view
takes only the layers' ids and a miss searches the layers one by one. With the union, a child's claim
rebuilt it from every layer since the last merge (its finalized layers are fewer than the view it
inherited from the validator), quadratic in the layers: 0.2-463 ms a claim, median 102-143 ms, on
AWS. The driver's "kid" line (claim_us, run_us, misses) shows no cost on its small blocks: over 630
children, claims 223 us against 197 us, the rest 403 against 323 us (union first, noise).

## 4. Roots through r3 (TL_D3_R3=1, node/state_disk3_r3.tl)

`d3_close(out32)` is the one call that roots: "the root of the state at the current position". With
TL_D3_R3=0 it stages the path's writes into v2 and calls `v2_root_pending` (section 3). With
TL_D3_R3=1 (the default) it closes W2's streaming root engine (store/r3.tl, docs/engine/r3.md) and waits for its root, and
v2 roots nothing on the block path: finalization takes r3's root. (r3 was off by default since the bench-box
A/B at f024a759, bloat10gf, MEM_CAP=24G, N=2: 7,662 / 7,702 cold tx/s and 19.2 GB peak with r3 against
9,317 / 9,228 and 14.6 GB with v2 roots, because finalization rooted each block again in v2 with kept layers
off; that is what this section's given roots and kept layers remove.) Default again since W2's bench-box A/B at
main 3767d6c1 + 9c9d142e + 9a2400b7 (EPYC 9254 capped at 2.9 GHz, performance governor, bloat10gf, 60 s loads,
N=3 interleaved): TL_D3_R3=1 11,039 / 11,158 / 11,022 cold and 11,248 / 11,115 / 11,306 warm tx/s, 18.4 GB
cgroup peak, 445 CPU s; TL_D3_R3=0 6,112 / 6,288 / 6,207 cold and 6,139 / 6,073 / 6,066 warm, 12.1 GB, 572 CPU s.
Medians +77.8% cold, +85.2% warm, at +6.4 GB peak (under MEM_CAP=24G).

- **One state, following the position.** r3 holds one state; node/state_disk3_r3.tl keeps it equal to the
  record table's state at r3's position (`d3s_p`, the overlay slots from the head to `d3s_top`, the open
  block included) and moves that position to the node's (`d3_top`) before every write it streams and every
  root (`d3s_sync`): the keys the slots off the common prefix wrote are streamed at their visible value at
  the new position (accounts first: `r3_acct`, or `r3_delacct` for an absent one; a wipe on the new slots as
  `r3_delacct` then `r3_acct`; then slots by hashed key). Tries are canonical, so this equals
  node/state_full.tl's switches without writing any record.
- **Writes stream as the block executes.** The table's write calls are wrapped (`d3s_aput`, `d3s_sput`,
  `d3s_akill`): each streams the key's new visible value with the cached hashed keys (`v3t_ahk`,
  `v3t_shs`), so r3's workers apply and hash ahead (TL_D3_R3_FLUSH writes per worker between passes,
  default 4096) and the close does only the tail.
- **Undone writes.** A revert (`d3s_revert`) captures the keys the journal's records from the checkpoint
  name before `v3t_revert`, an abort (`d3s_abort`) the open slot's lists before `v3t_abort`; both stream
  the restored values after. A drop (`d3s_drop`) of a slot on the path positions the table at its parent
  first, so the sync still sees the dropped slots' lists. A commit (`d3s_commit1`) of r3's bottom slot only
  shortens `d3s_p`. A wipe that is undone (its slot dropped, reverted or switched away) is rebuilt: r3
  dropped the account's storage at the wipe, so `r3_delacct`, `r3_acct`, the store's slots by hashed key
  (`v2_slots_iter` / `v2_next_hs`) when no visible wipe hides them, then every slot of the account the
  current path wrote (`d3s_rebuild`).
- **Given roots** (store/v2_wal.tl: W2's `v2_finalize_given` and `v2_given_settle`, W1's `v2_keep_given`). At store open
  `v2_given_settle` merges every layer (a recovery has replayed the WAL with v2's own roots first, so every
  replayed record's root is checked), and from then on v2's RAM summaries and TT pages are the pages' state
  (the superblock's block M) and the layers M+1.. carry no summary changes. Each merge roots its layers over
  the pages itself and halts (V2_HALT + 23, exit 116) unless that is the newest finalized block's given root;
  a forked merge exports the summaries its root changed and the node takes them at the adoption
  (`v2g_export`, `v2g_adopt`): the root check of given roots, off the validator thread. With r3's bucket
  records (`v2g_buckets` before each finalization, docs/engine/r3.md "Flat merges") a merge installs each dirty
  bucket's record instead of rebuilding it from its leaves; every TL_V2_RECHECK-th merge (16) re-roots fully and
  compares (exit 119 on a mismatch). The node does not pass them yet (W1). Tries are not made or
  deepened for given blocks (correct; slower merges for tries that grow). Tests: tests/store/v2_dst.sh modes
  G, H, I and tests/store/v2_kill.sh's given section (canaries 41-44), tests/store/v2g.sh (section 8).
- **Kept layers with r3** (`d3s_keep`). A sealed slot whose root came from r3's last close, taken at that slot,
  over the kept chain (another fork's kept slots popped first) and without a destroy, is staged alone and kept
  as v2's next unfinalized layer with that root and the storage roots r3 exported for that close
  (`r3_sroot_get` records: every account the close's writes changed), through `v2_keep_given`; its commit is
  `v2_finalize_kept` (the WAL record from the layer, nothing rooted). A kept layer needs every storage root exact:
  an owner r3 did not export is taken from the store when its staged slots change nothing (`v2g_same`: r3
  exports no account whose storage its writes left as it was, such as a delete of an absent slot), else the
  keep is refused. (A finalization from staging can still leave a root unknown, zero, when r3 exported no
  owner whose storage changed: `bk_state_has_storage` then answers from the store's slots, `d3_any_stored`, and a
  fill reads that owner's slots from the store.) Fills over kept layers stay right as in section 3 (a key in a kept layer is resident with a
  version); the rebuild of an undone wipe lists the store's slots over the kept layers on the path (another
  fork's popped first) and streams the path's writes after them.
- **Finalization from staging** (`d3s_fin`: a slot that was not kept, such as one with a destroy, another fork's
  chain, or a seal without a root). r3 closes at the head and then at the slot, so the second close's export
  names every account the slot changed over the head; that root must be the one the slot was sealed with
  (exit 73), then `v2_finalize_given` with it. Two r3 closes, on the rare path only.
- **Bucket records** (W2's flat merges: store/v2_merge.tl `v2g_buckets`, store/v2_root.tl's v2f_ section). After a close r3
  exports a record per bucket of a v2 trie (D >= 1) the close's writes touched: the bucket's summary at the
  close's state (`r3_bk_n`, `r3_bk_get`, gone once block bn + 2 closes). They follow the storage roots' rule: a kept
  slot's are copied at its keep from the close at that slot into a ring arena (`d3s_bk_keep`, 256 MiB NORESERVE,
  mapped at open) and handed to v2 right before its `v2_finalize_kept` (`d3s_bk_kept`); a finalization from staging
  copies the second close's and hands them right before `v2_finalize_given`. A set that is gone, overflowed or has no
  room is none: v2 drops the record of every bucket the block's layer touched, so such buckets are rebuilt;
  records from a close whose previous one was another state can cover more buckets than the slot changed,
  each at the slot's own state, which is what v2 keeps. Merges install records instead of rebuilding buckets;
  every TL_V2_RECHECK-th merge (16) rebuilds and compares them (exit 119), and the given-root check still
  holds every installed hash. r3 learns a trie's depth once per start, so after an adoption that loaded a
  trie at a new depth (`v2g_stat(11)` moved) r3 restarts at its next root (counted as depthrestarts).
- **The provider** (store/v3_r3p.tl) answers from the pages alone under given roots (`v2l_off` around every
  `r3p_sum` and `r3p_leaves`): a state at or after r3's base whose summaries and leaves agree. r3 starts and
  restarts over the pages with the finalized layers above them streamed first (`v3p_catchup`: each layer's
  accounts, then its slots, oldest first), so it never asks about a prefix a layer changed; the slots above
  the head (kept layers included) are what the next sync streams. Each worker holds a generation-only reader
  epoch (`v2e_reserve_gen`): the pages it reads stay, and the delta ring reuses layer bytes as if it did not
  exist. Every TL_D3_R3_EPOCH finalizations (256) r3 restarts at a block whose adoption left at most 8 layers
  (or past twice the epoch), so the pinned pages go back to the store and the resident tries are rebuilt on
  demand. An inline r3 (TL_D3_R3_W=0, tests) does not restart. Reading the layers too (canary 3) changes no
  answer, by construction: the layers' keys were streamed, so r3 never asks about a prefix holding one; a
  restart that streams no layer (canary 4) gives wrong roots.
- **Memory** (r3 on before this: 19.2 GB peak against 14.6 GB with v2 roots, box N=2). Two costs are gone. (1)
  Finalization rooted in v2 on the validator thread, so every v2 root rewrote summaries, LEAF value slots and
  staging arrays the forked workers still shared copy-on-write: up to the node's whole private v2 heap copied
  once per r3 epoch. Now v2 roots nothing on the block path (summaries change only at an adoption's import).
  (2) Each worker's reader epoch pinned the delta ring's bytes for 256 finalizations; now it pins its
  generation only. What r3 adds is its own: the shared mapping (`R3_SHB`, 528 MiB) and each worker's resident
  tries, which grow with the keys an epoch touches until its restart (eviction of persisted subtries is r3's
  next lever, docs/engine/r3.md). The peak has to be measured on the box (MEM_CAP=24G) before it counts.
- **Measured (smoke, this Hand: 5 vCPUs shared with other jobs; ratios only).** tests/store/v2g.sh's driver,
  BENCH 1 (blocks of ~1.8k and ~9.8k writes over bucket-16 tries, every block kept and finalized two behind,
  merges every 32 blocks; R=2 and 4, N=3 interleaved): validator-thread ms per block for the root plus the keep
  and the kept finalization, v2's (`v2_root_pending`, `v2_keep_root`) against r3's (close to root, then
  `v2_keep_given` with r3's storage roots): ~1.8k writes 11.3-13.3 against 4.7-5.8 (2.0-2.8x), ~9.8k writes
  53.8-55.7 against 18.2-19.1 (2.9-3.0x). The root alone: 8.3-9.6 against 1.5-2.3, and 43.1-45.0 against
  4.8-6.5. Staging the writes costs 1.05-1.3x more with r3 (they also stream into r3's rings as they are
  written, on the executing thread), and `v2_keep_given` 1.3-1.6x more than `v2_keep_root` (it reads the stored
  fields the root's preparation read before); counted in, ~9.8k-write blocks take 30.8-31.3 against 64.8-66.5
  ms (2.1x). tests/node/state_disk3's 400-step overlay workload (blocks of a few writes, R=4 on 5 shared vCPUs)
  is still slower end to end with r3: r3's per-close barriers dominate blocks that small. Long run, 1,600
  blocks of ~8.5k writes (bucket 16, R=4; tries that grow are never made or deepened under given roots):
  root plus finalization 13.2 ms against 51.8 with v2's, flat by quarter (10.5, 10.2, 9.7, 10.4 ms of
  keep and finalization against 9.1, 8.3, 8.3, 8.6), 51 merges each, no finalization waited for a merge
  (`v2m_stat(2)` 0). Merge CPU (the forked merges' user + system time, RUSAGE_CHILDREN) per finalization over
  the same run, with W2's records (37645e2e): v2's roots 9.3 ms (299 ms a merge), r3 without records 11.9
  ms (381), r3 with records 7.7 ms (246 ms a merge; ~2.8k records a block, 865k installed, 56k checked by the
  every-16th re-root). Handing them costs the validator thread ~1.4 ms a block here (10.6 -> 12.0 ms keep and
  finalization). Small state (96k leaves): W2's 5.2M-leaf numbers are in docs/engine/r3.md.

Exits: 74 an r3 call failed (a worker died or halted, or r3's export overflowed twice at a finalization from
staging), 73 r3's root differs from the one a slot was sealed with, or r3's state and the batch disagree on an
account's existence (v2's 19).

## 5. The prefetch hook (d3pf's src-tl/store/v3_pf.tl)

Fill entry points, owner process only, each inserting the committed value and returning the resident entry
unchanged when the key is already there (a late or duplicate prefetch is harmless):
`v3t_afind(addr20)`, `v3t_afill(addr20, exists, nonce, bal32, ch32, cc32, srne)`, `v3t_sfind(addr20, slot32)`,
`v3t_sfill(acct_entry, addr20, slot32, val32)`; node/state_disk3.tl's `d3_acct` / `d3_slot` show the
v2 record layout and the empty-storage shortcut. A value filled must be the finalized one: fill misses only.
Once kept layers land (section 7) v2's reads see unfinalized kept layers too, which stays correct for a
non-resident key (a key in a kept layer always has a live version in the table). Batched probes
(the engine lead's ask): `v3t_afind_many(keys, kn, out, on)` (kn / 20 packed addresses) and
`v3t_sfind_many(keys, kn, out, on)` (kn / 52 keys, each addr20 | slot32) write each key's entry, or 0,
into out (on bytes, a word each) and return how many were found; they find and never fill. Each group of
16 hashes its keys, loads every home index cell, then the first word of each entry those cells name
(independent loads, so the group's DRAM misses overlap), and only then probes each key with
`v3t_afind` / `v3t_sfind` over lines now in cache: the answers are the single probes' by construction.
tl0 has no prefetch instruction; the independent loads are how the misses get in flight.

**Off in v2 bundles again (Nov 28, the box A/B right below).** scripts/harness/tempo now sets TL_V3_PF=0 and
TL_V3_PF_BLK=1 for v2 bundles when unset (the binary's defaults). With the stager (TL_D3_STX=1) and the RPC
hold on, the admission prefetch caps the mempool process: at 150k offered txgen gets ~30k through with it and
46-67k without, and the consensus process then fills its blocks. Bench boxes (m4-metal-large FRA, EPYC 9254 at
4.15 GHz, performance governor), bundle pack.sh at 0420b199, K=1, cold, MEM_CAP=24G, DURATION=60, TXGEN_PIPES=4,
N=3 interleaved on per dataset and rate (one box per dataset/rate pair, two for bloat10gf), harness defaults
otherwise; "off" is TL_V3_PF=0 TL_V3_PF_BLK=1; serial busy and build us/tx from scripts/engine/loadprof's
psamp.py and breakdown.py (the validator thread's CPU share and P lines' b per transaction); 150k mp0 is
TXGEN_SEND_ARGS="--max-pending 0":

| Dataset | Offered | Prefetch | cold tx/s (runs) | med | warm tx/s (runs) | med | offered cold/warm (med) | read B/tx cold/warm (med) | serial busy cold/warm (med) | build us/tx cold/warm (med) | cgroup peak GB (max) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| bloat10gf | 50k | on | 27,991, 28,178, 27,897 | 27,991 | 28,156, 28,204, 27,695 | 28,156 | 29,335 / 29,347 | 104 / 178 | 0.77 / 0.72 | 21.8 / 20.5 | 25.8 |
| bloat10gf | 50k | off | 29,504, 29,880, 29,988 | 29,880 | 29,744, 30,412, 30,226 | 30,226 | 31,017 / 31,544 | 100 / 180 | 0.81 / 0.76 | 22.1 / 20.9 | 25.8 |
| bloat10gf | 150k mp0 | on | 28,921, 28,981, 28,460 | 28,921 | 29,004, 28,870, 28,591 | 28,870 | 31,096 / 30,241 | 101 / 174 | 0.78 / 0.73 | 21.7 / 20.4 | 25.8 |
| bloat10gf | 150k mp0 | off | 29,772, 29,238, 29,920 | 29,772 | 31,448, 31,303, 31,511 | 31,448 | 67,262 / 61,446 | 96 / 378 | 0.85 / 0.84 | 24.4 / 22.7 | 25.8 |
| bloat75gf | 50k | on | 25,324, 25,124, 25,362 | 25,324 | 17,654, 20,165, 18,784 | 18,784 | 26,467 / 19,791 | 332 / 3,281 | 0.72 / 0.52 | 23.2 / 23.3 | 25.8 |
| bloat75gf | 50k | off | 26,710, 26,462, 27,082 | 26,710 | 20,481, 19,491, 20,133 | 20,133 | 27,918 / 21,586 | 328 / 3,331 | 0.75 / 0.55 | 23.2 / 23.8 | 25.8 |
| bloat75gf | 150k mp0 | on | 26,630, 26,545, 26,533 | 26,545 | 19,587, 19,146, 20,524 | 19,587 | 29,469 / 22,079 | 291 / 2,738 | 0.74 / 0.55 | 23.3 / 23.4 | 25.8 |
| bloat75gf | 150k mp0 | off | 27,730, 28,255, 27,881 | 27,881 | 24,445, 25,165, 24,801 | 24,801 | 65,214 / 46,082 | 246 / 2,368 | 0.82 / 0.70 | 26.5 / 24.3 | 25.8 |
Off wins in every cell, cold and warm at both sizes (75 GiB 50k warm by median; its runs overlap). The
serial thread gets busier (0.77 -> 0.85 cold at 10 GiB 150k) and build us/tx rises (21.7 -> 24.4) since the
block path reads its own cold keys, but blocks fill faster than the prefetch saved. The cgroup peak is the
24 GiB cap in every arm (page cache included), no OOM.

The earlier A/B that turned it on: Bench box (m4-metal-large, performance
governor, bloat10gf, cold, MEM_CAP=24G, 45 s phases, N=2, eb545aea, TL_D3_R3=0), off against on:
hot load 10,886 / 10,896 -> 11,343 / 11,196 cold and 10,504 / 10,619 -> 10,805 / 10,628 warm tx/s;
WORKLOAD=cold 5,739 / 5,717 -> 7,849 / 7,894 cold and 7,541 / 7,647 -> 8,444 / 8,349 warm (TL_V3_PF_BLK=1:
7,779 / 7,863 cold). On an earlier, slower box at 326f1c2, 75 GiB hot was neutral (4,029 / 4,040 -> 4,043 / 4,077).

**In the node (TL_V3_PF, binary default 0).** disk3's `bk_state_begin_block` calls `d3pf_block`
(node/state_disk3_pftx.tl) once the block is open. node/import.tl's imp_execute1 publishes the block it is about
to run right before `state_begin_block` (`hd_hx_t0` / `hd_hx_n`, its senders in `imp_senders`; a tx whose
sender a TL_PAR worker still recovers, `imp_px_need`, is skipped) and clears `hd_hx_n` around it, so built and
verified blocks alike are read ahead and any other `state_begin_block` reads nothing. No shared file changes:
the full validator and follower build byte-identical. node/state_disk3_pfb.tl's `d3pf_txs`:

1. derive: per tx node/state_disk3_pftx.tl reads the fields (fee token, calls, expiring nonce, as the
   handler reads them) and node/state_disk3_pf.tl's `v3k_*` turn them into keys (TIP-20 balances and config
   words, the FeeManager's user token, the TIP-403 receive policy, the sender's account, the expiring nonce's
   seen entry from `v3k_exph`, the handler's hash); per block the fee keys, the nonce ring from its pointer
   and the precompile accounts (no ring or seen keys while node/state_disk3_hot.tl holds them resident,
   d3h_st 1: v3k_nres). The list deduplicates through a hash set (16,384 keys; a block past that is
   read in several batches);
2. `d3_prefetch`: keys the table holds are dropped (probed in two batches, store/v3_rt.tl's `v3t_afind_many` /
   `v3t_sfind_many`), each slot's owner account added; one `v3p_run`; accounts
   filled first through `d3_afill_rec` (the miss path's own fill), then slots through `d3_scold` (the miss
   path's rule for reading the store at all, then, as d3_slot does, node/state_disk3_hot.tl's d3h_answer before the
   batch's value) and `v3t_sfill`;
3. counters: `d3pf_stat` (blocks, keys, held, accounts and slots filled, over capacity, owner missing) beside
   the execution-time misses `d3_stat` 3 and 4; TL_V3_PF=2 prints "state_disk3: pf blocks .. keys .. held ..
   filled a/s .. misses a/s .. pages .. ios .. over .." (over: keys a full list or batch dropped) after each of the first 16 blocks, then every 64; TL_V3_PF=3 the
   same line with no prefetch. The ring and page list are set up at store open (d3pf_open): the block path is a @run
   path, which may not map memory (tl0c error 61), so v2d_read_batch never sets a ring up (store/uring.tl's
   ur_get_batch_up: the ring when this process set one up, else pread).

A prefetch changes no result, only when a read happens: v3p_run answers each key as v2_account / v2_slot
would at that moment, a key the table does not hold has no version on any path, and v2's committed state
moves only at a commit, which updates the entries it wrote. tests/node/state_disk3/run.sh runs its workload
with TL_V3_PF=2 (src-tl/tests/d3pf_front.tl prefetches keys the workload uses before every block), with and
without a 1 MiB table budget, alike with STATE_FILES=full, with fewer execution-time misses than the same run
under TL_V3_PF=3, and a canary (TL_V3_PF=8: prefetched slots filled zero) caught.

**From admission (TL_SPLITVAL=1 with TL_V3_PF=1 or 2).** The split mempool process reads cold keys ahead
as it admits, and the validator takes them through store/v3_pf.tl's side table (shared memory only
admission writes; its rule: an entry of epoch E at view horizon T is taken only when no layer since T wrote
the key or wiped its owner and nothing T held was popped; DST in tests/store/v3_pf.sh):

- Store open (`d3pf_open`, before the fork): with the reader slot reserved (`st_fork_rd` 1),
  `v3p_side_init`, `v3p_open_epoch`, and `v3p_sfirst` 1. The write horizon is noted at every layer the
  validator makes or drops: `v3p_note_staged` right before `v2_keep_root` (`d3_keep`) and before
  `v2_finalize` (`d3_commit1`; not before `v2_finalize_kept`, whose layer was noted at its keep),
  `v3p_note_pop` before `v2_unfin_pop` (`d3_kpop_to`). disk3 calls no `v2_unfin_drop`.
- Admission: node/rpc_pool.tl's `pl_admit` asks `rpc_acct_known(pl_from20)` right after it recovers the
  sender; disk3 links its own RPC state seam (node/rpc_state_disk3.tl, node/rpc_files.sh), whose
  `rpc_acct_known` given `pl_from20` reads transaction `pl_t` ahead (`d3pf_admit`, node/state_disk3_pfb.tl),
  so no shared source changes and the full validator and follower build byte-identical. In the mempool
  process only:
  the validator's epoch e0 (`v3p_vepoch`), the view pinned (`d3r_pin`, `sd2r_begin`), the transaction's
  keys (`v3k_from_tx`, the ring and seen keys aside: `v3k_nres` 1), the ones the table holds dropped
  (`v3t_rd_a` / `v3t_rd_s`), each slot's owner added, one `v3p_run` at the process's view (its own
  io_uring ring, `v3p_warm` 1: admission's own reads then hit v2's page cache), then
  `v3p_side_put(e0, v3p_view_top())`. Keys of a page freed under the view (V3P_BAD) are not put.
- Validator: `v3p_run` with `v3p_sfirst` takes each key's side entry first (V3P_SIDE: no resolve, no read),
  so the block-begin batch reads only what admission did not; an execution-time miss asks the side table
  before the store (`d3pf_side_acct` in `d3_acct`, `d3pf_side_slot` in `d3_slot` after
  `d3h_answer`: a keccak of the key, then one 256-byte entry). TL_V3_PF_BLK=0 derives no keys at block
  begin at all (the block path then only asks the side table at its misses).
- Counters (TL_V3_PF=2): the validator's line adds "side a/s X/Y" (execution-time misses the side table
  answered), "side batch B" (batch keys it answered), "batch reads R" (batch keys read from the store) and
  "refused miss/torn/stale/epoch"; the mempool process prints "state_disk3: adm pf txs .. keys .. resident
  .. read .. pages .. ios .. puts .. bad .." after each of its first 16 admissions, then every 4096.
- tests/node/state_disk3/run.sh: TL_SPLITVAL=1 TL_V3_PF_SPLIT=1 (src-tl/tests/d3pf_front.tl forks a child
  that reads as the mempool process and, before each block, reads the block's draw ahead into the side
  table): alike with STATE_FILES=full at TL_V3_PF_BLK 1 and 0, with and without the 1 MiB budget, the
  side table answering and the store reads at execution below TL_V3_PF=3's; the canary TL_V3_PF=9 (the
  rule not applied) is caught. tests/store/v3_pf.sh runs half its batches side-first.
- Hand smoke (ratios only; bloat1gf, cached, load.sh tip20 expiring at 3,000 offered, 20 s cold, N=1): store
  reads at execution after 16 blocks 1,036 accounts / 15,655 slots without the prefetch (TL_V3_PF=3), 9 / 459
  with TL_V3_PF=2 (side batch 5,975, batch reads 189) and 56 / 546 with TL_V3_PF_BLK=0 (side a/s 978 /
  11,174). tx/s fell on the Hand (1,435 without, 1,173 and 862 with): the mempool process pays a batch per
  admission (its slow admissions 378 -> 600) while a cached store makes cold reads cheap, so only the bench
  box at 10 and 75 GiB says whether it pays.
- **TL_V3_PF_ADM** (d3warm, 2026-11-28; default 1, today's behaviour): what admission's reads ahead feed.
  1: the side table and the mempool process's own epoch cache; 2: the epoch cache only (no side table is
  mapped, the validator asks none and pays no keccak at its misses). The block-begin batch alone, with no
  admission reads ahead, is TL_V3_PF=4; it loses on the bench box (8100c46a, 10 GiB, 150k offered, N=3
  interleaved: TL_V3_PF=0 30,575 / 31,127 / 31,296 cold and 33,071 / 32,399 / 33,264 warm tx/s against TL_V3_PF=4
  28,289 / 28,393 / 28,479 and 29,239 / 30,071 / 29,881, -9%: 99.6% of the block's keys were already resident,
  so the block-begin derivation is serial cost with nothing to fill; it stays off). In both modes `d3pf_admit_list` puts every answer of its batch into the
  mempool process's epoch cache (node/state_disk3_rd.tl `d3r_batch_fill`: the caches `d3r_cacct` /
  `d3r_cslot` already fill on a miss) when the miss rule holds for the batch as a whole: eviction's
  sequence taken (`d3r_probe(1)`) before the residency probes, `d3r_miss_ok` after the last read, with the
  slot rule (it asks the view for at least what the account rule asks). Nothing is put when a page was freed
  under the view. So once admission reads a slice ahead BEFORE it validates it, pl_validate's misses are
  cache hits instead of a pread chain each. The hook W4 calls (node/rpc_pool.tl is theirs): in the
  intake loop, for each transaction of the slice once it is decoded into pool slot t with its sender at
  pl_from20, `rpc_acct_known(bufaddr(pl_from20))` with `pl_t = t` (node/rpc_state_disk3.tl: d3pf_admit adds
  its keys), then one `rpc_admit_flush()` (one view, one hash batch, one io_uring page read), then
  pl_validate each; pl_admit must then not call rpc_acct_known again for those transactions (it would only
  list keys already resident or cached, but costs the derivation). Today pl_admit calls it per transaction
  right before pl_validate and node/spv.tl flushes after the slice, so the flush only helps the
  validator (mode 1). Counters: the mempool process's "rd lag=" line ends in " ahead=" (keys put), the
  test front's child prints "d3r reads= ... ahead=". TL_D3R_CCHK=1 (tests) reads every answer the epoch
  cache gives from the store too at the same epoch under the miss rule and halts (75) on a difference; 2
  is its canary (batch slots put with a bit flipped). tests/node/state_disk3/run.sh: modes 1 and 2 (with the
  1 MiB budget, and with TL_V3_PF_BLK=0), with the stager, the lagging view and the check on: alike,
  ahead > 0, no side table in 2; the canary caught in 3 of 3 seeds.
- Admission runs in ONE process holding the reserved reader slot. If admission moves into several front
  processes (W4), each needs its own reader slot (`v2e_reserve` before the fork) or the hook must stay in
  the mempool process.

## 6. Stubs (follow-ups)

node/state_disk3_stub.tl answers what node/state_store.tl answers:

- write-set mirror: `ovl_ws_apply`, `ovl_mirror*`, `sf_ml_op` (`ovl_dump` and `ovl_load` are the build child's,
  section 12):
  TL_PAR's persistent verifier workers (node/vpx.tl) need them (the split mempool process does not:
  section 3.1);
- the speculative builder's fork (node/propose.tl pr_fork) shares the table and halts at its first state
  read (92, `d3_rd`; before 2026-11-27 it read, filled and wrote the table, then halted at its first write,
  93): off in loads (TL_SPEC=0 in buildbench); the store's side of a forked builder over the pending
  blocks is section 12 (W3's glue calls it);
- record hints (`state_hint_*`), slots overlays (`st_q_*`, `st_x_*`), fork hygiene (`state_fork_skip`,
  `state_cow_own`; `mm_fork_idle` is node/state_disk3.tl's: section 3.1), `state_dirty_drop`,
  `state_par_settle`, `state_pool_prefault`;
- snapshots (node/snap_stub.tl, with node/snap.tl's buffers for node/val_glue.tl); eth_getProof
  (node/rpc_proof_disk3.tl: unavailable) and its history (`sfh_*`: not linked);
- `prestate_config`, `prestate_bloat_presize`, `sf_file_size` (sizing for in-memory loads), a TEMPOSB dump
  on the F line (import it into a datadir first), `st_back` (no ST_BK_WARM).

## 7. Next steps

1. Measure on the bench box (the W1 lead's): `STATE_FILES=disk3 sh scripts/harness/pack.sh OUT` packs a
   bundle with the V2 datadir tool (Store Format 3), then `TL_FRONT_DISK3=<bundle>` with scripts/storage's
   import, load and buildbench as for disk2. The front sets TL_SPLITVAL=1 for any v2 bundle (section
   3.1).
2. The W2 write log (section 4); the expiring-nonce miss answer (section 9) and batched probes
   (section 5) landed.
3. Admission prefetch over the side table landed (section 5, TL_V3_PF, off by default): A/B TL_V3_PF=1 against
   0 (and TL_V3_PF_BLK=0) with TL_SPLITVAL=1 on the bench box at 10 and 75 GiB.
4. WAL pre-write landed (store/v2_wal.tl `v2w_prewrite`, store/v2_wal_file.tl `v2wd_prewrite`;
   TL_V2_PREWRITE=1, which the front sets for v2 bundles): a WAL without an id has both halves written
   with zeros and synced before its id is, so a crash leaves it to be written again and recovery stops at
   the zeros (no magic) as at unwritten blocks. Smoke on the hosted Hand, 4 KiB records each synced:
   458-511 µs appending into fallocated blocks vs 135-205 µs over pre-written ones.
5. r3 (section 4): finalization takes r3's root and keeps layers (landed); deferred roots for the
   pipelined node landed (section 10: block N+1 executes while r3's workers root N). Next: a provider view that advances (the pages-only
   provider can move to a newer generation's index with its fork's summaries, since r3 never asks about a
   prefix written since its base) instead of the epoch restarts; tries made and deepened under given roots
   (the merge knows each owner's leaf count: the node can promote at the adoption); r3's eviction of
   persisted subtries for its memory.

## 8. Tests

- tests/store/v3_rt.sh: the table alone against a model (store/drivers/v3_rt_dst.tl: fills, reads, writes,
  destroys, checkpoints and reverts, seals, aborts, drops, commits, evictions with tiny budgets and tiny
  indexes, overlay lists checked against the model), 8 fixed seeds, two long runs, 32 rotating seeds;
  canaries 1-3 (a read ignores the wipe, a revert keeps versions, eviction drops dirty entries) each caught.
  Forked readers (the driver's 4th argument): a reader process hammers `v3t_rd_a`/`v3t_rd_s` on random
  keys, keeping each view for up to 64 reads, while the owner commits, evicts and reuses entries with
  spins inside each change (`v3t_slow`); every commit first writes its committed state into a shared ring
  of epochs (the store, whose epoch moves before the table's, as `v2_finalize` does), and every value the
  reader takes, resident or from the store, must be the ring's state at the epoch it pinned. Seeds
  1..8, a 60,000-step run and a rotating seed. Canaries 4 (the seqlock ignored) and 5 (a miss trusted)
  are caught at every seed by directed reads (READER=3, below: the reader parks inside an entry copy
  while a commit changes it, or before the store read of a miss while the next block commits).
  xe-owned entries (section 13, the driver's 5th argument): keys marked xe-owned between blocks,
  written at every commit in the model only, handed back and compared, alone and with both readers; canaries
  11 (eviction drops a marked entry), 12 (a reader trusts one) and 13 (a lagging reader answers one from a view
  behind its epoch) each caught. It caught the first miss rule (no eviction since the pin and the newest evicted stamp at
  most E), which missed that the store finalizes a destroy of slots never resident before the table
  commits it. One writer (store/drivers/v3_rt_fork.tl, seeds 1..8 of each mode): a forked reader holding
  the reader slot reads 20,000 random keys, resident and missed, only through the reader protocol and
  takes the store's values while the owner fills and evicts with spins inside each change; a forked child
  on the owner's miss path, or filling an account, a slot or a hashed slot, evicting with no budget or
  writing an account in a block it opens with its own token, halts in `v3t_own` (exit 92) with the
  owner's index cells, live counts, high-water marks and version heads unchanged; a reader's
  own child holds no slot and halts at its first read; after each, every index cell names a used entry
  of a key of the state, once, at its hash, with the store's value. bugrev/v3_fork_fill (the handle
  without MADV_WIPEONFORK: the child inserts, and in mode 1 the owner's index breaks) and
  bugrev/v3_own_token and bugrev/v3_own_write (a token made before the fork, filling or evicting: 118).
- tests/bugrev/d3_has_storage_top: a path walk that started at the open block alone (found in review
  before landing) put back; tests/node/state_disk3 must catch it.
- tests/node/state_disk3/run.sh (GROUP=disk): STATE_FILES=full against disk3 through
  drivers/node_state_disk.tl's overlay workload: every G, E, R and C line alike per seed, the store's root
  after every commit the head's, SIGKILL early and late then reopen and a second workload, eviction under
  TL_V3_RT_MIB=1, restart against the v1 disk node's commits, and without slot preimages (alike: disk3
  needs none), and at least 40 of the 48 pipelined blocks finalized from their kept roots (48 in every
  seed run), with TL_D3_R3=0. With TL_D3_R3=1 (given roots), inline and at 1 and 4 workers, every line alike
  too, at least 40 of the 48 pipelined blocks finalized from layers kept with r3's roots (48 in every seed run),
  every finalization from staging closed again in r3 and checked against its sealed root, live writes, moves
  and rebuilt wipes seen; restarts every 3 finalizations (over the pages, the layers streamed), eviction and
  kills likewise (the reopen replays the WAL with v2's roots), the nonce workload too, and a canary (the 10th
  finalization from staging handed a root off by a bit) caught; merges every block and every 32
  (TL_D3_MERGE_K) with restarts every 3 finalizations alike, and a restart that streams no layer
  (TL_D3_R3_PCAN=4) caught; with every merge checking r3's bucket records (TL_V2_RECHECK=1) at both
  intervals, and a record's leaf count off by one (TL_D3_R3_PCAN=5) caught (exit 119). The workload's writes
  touch few bucketed tries (2-4 records a run); tests/store/v2g.sh exercises records in bulk. Mutants that skip the revert or abort capture,
  the rebuild of an undone wipe, or the drop's repositioning each fail it (the roots differ). A run without
  the knob roots through r3 (the default).
- tests/store/v2g.sh (GROUP=store): store/drivers/v2g_dst.tl, datadir v2 under given roots against a model
  rooted from scratch by store/mpt_mem.tl: blocks finalized from staging or kept (`v2_keep_given`, up to 3 deep,
  finalized whole or popped), reads of accounts (their storage roots too) and slots through the layers equal
  to the model's after every block, forked merges with the summaries' export and import, drops without a close
  and reopens (the WAL replayed with v2's roots: the reopened root and block the last finalized ones), a clean
  close, reopen and one block rooted by v2 over the merged summaries; roots from the model (a changed owner's
  storage root left out of a keep must make it refuse) and from r3 over the pages-only provider (inline;
  1, 2, 4 forked workers on generation-only epochs with pops, reopens and restarts streaming the layers);
  a canary (a finalization handed a root off by a bit) caught. With forked r3 workers each block's bucket
  records are handed as the node hands them and every merge checks them (v2g_selfcheck: 33,727 handed and
  19,684 checked in seed 1's run), restarting r3 after a depth change; a record's count off by one (canary
  1000) caught (exit 119). BENCH 1 times the block path (section 4).
- tests/store/v3_r3p.sh (GROUP=store): r3 over the provider against v2_root_pending on random datadirs
  (buckets 2, 4, 16, 512), inline and 1, 2, 4 forked workers on pinned views while v2 merges and frees
  pages, with restarts; canaries (a NODE hash off by a bit; workers without a reader epoch) caught.
- The whole validator builds: `STATE_FILES=disk3 sh scripts/node-devnet/build-validator.sh seed/tlc OUT`;
  scripts/scorecard.sh builds the disk3 seam beside disk and disk2.

## 9. The expiring-nonce ring and seen set (disk2's v2q, 29247689)

disk2 holds the Nonce precompile's ring (3,000,000 slots by index) and seen set (seen[h] for every h in
the ring) resident in node/state_disk2_hot.tl over store/v2.tl's generic `v2q_*` (an open-addressing table
of hashed slots naming value entries, and `v2q_scan`, which fills it in two passes over the owner's pages,
~6 s on bloat10gf, in a forked builder). It answers record-table MISSES on the owner with the store's view.

- **It fits disk3's model as a miss answer, not as the state.** disk3's version chains, overlays and
  journal hold every pending write of those slots as they hold any slot's; a miss is by construction a key
  no pending block wrote, whose answer must be the finalized value, which is what v2q's tables hold. So
  `d3_slot` can ask them before `v2_slot` (one probe of a resident table instead of an index search, a
  page read and a decode), and the answer becomes the entry's committed value as any fill does. Reading
  ring/seen slots from v2q directly on every read (bypassing the record table) does not fit: v2q has no
  versions, so a pending block's write, a revert or a fork switch would not be seen.
- **What cannot be linked as is:** node/state_disk2_hot.tl reads store/state.tl's records (`st_sfind`,
  ST_A_SIZE spans), disk2's reader (`sd2r_*`) and eviction (`sd2e_*`); disk3 links none of them. The reuse
  is the store half (`v2q_find/get/put/del/scan`, unchanged) under a disk3 binding of about the same
  size: the forked builder over a reserved reader slot (`v2e_reserve`, as disk2), the miss answer in
  `d3_slot` for the Nonce owner, and the sync. The sync is simpler than disk2's `sd2h_sync`: a committed
  value only leaves the table at an eviction, so the eviction of a Nonce-owner slot entry writes that
  entry's committed value into v2q's table (`v2q_put`/`v2q_del` for seen, the ring value for ring[i])
  and nothing else is needed.
- **Memory:** v2q's tables are ~410 MB beside the record table; held instead as 6M v3_rt slot entries they
  would take ~1.06 GB, so the v2q tables stay the cold tier and the record table keeps only what was read.
- d3pf: ring and seen keys answered by v2q need no prefetch.

**Landed** (node/state_disk3_hot.tl, `d3h_`): `d3h_open` at `sb_store_load` forks the builder over a
`v2e_reserve` slot (finalized layers only, `v2e_finonly`; it dies with the node); `d3_slot` asks
`d3h_answer` before `v2_slot` (seen-table hits, ring[predicted or visible pointer], the absent seen
slot of the ring slot just answered); `d3_idle` runs `d3h_sync` before every `v3t_evict` (the
committed pointer then to now: each ring slot's committed value and the seen slots of the hashes it held
and holds, from the entries, `v3t_scommitted`) and `d3h_after_evict` after it (a ring that may have come
round is read again here, kept layers popped first); `d3h_commit` in `d3_commit1` drops the tables at a
committed destroy of the precompile (off 12: no chain makes one, the differential workload does: it was
the one wrong answer the check mode found, before this landed). TL_D3H_CHECK=1 reads every answer from
the store too and halts (75) on a difference. tests/node/state_disk3/run.sh: a store whose precompile
holds a ring that came round (nonce_dump.py), the workload's check_and_mark (the driver's nonce
argument) and a 1 MiB budget: alike with the check mode on and ring and seen answers given, and alike
with destroys of the precompile.

**The feeder: ring[ptr] and seen[ring[ptr]] resident before the block reads them** (`d3hf_*`). Answering
them as misses cost the validator, per transaction, two misses of the table, four keccaks (each slot's
hashed key to probe v2q, ring[ptr]'s raw slot to recognise it, seen[old]'s raw slot), three v2q probes
and two fills. Now the builder, once its tables are adopted (`d3h_poll` adopts on its status word, not
its exit), stays on as the feeder: through a mapping of its own (a header and two 12 MiB buffers of
192-byte tuples) the node asks it, between blocks (`d3hf_step` in `d3_idle`, after any eviction), for
the ring indices from the pointer as the position sees it on, three times the last block's advance plus
1,024 (at most 65,536); for each index i it writes (i + 1, ring[i]'s raw slot and keccak, the h the
table held, seen[h]'s raw slot and keccak). At the next `d3_idle` the node takes that buffer: for every
index from the pointer on, ring[i]'s entry with the table's value and, when the table still holds that h,
seen[h]'s entry with the seen table's value, each only when the record table has no entry (then the
table's value is the finalized one, the miss answer's rule), filled with its hashed key cached
(`v3t_sfill_h`: staging and r3 hash nothing). One writer per word: the node writes the request words,
the feeder the tuples and its done word, and the node reads a buffer only after done and before its next
request, which takes the other buffer. The feeder's racy read of h only skips a seen entry (it is
compared with the table's at insertion). `d3h_ring_at` answers "not ring[p]" without a keccak when the
window the last adoption made resident covers the pointer (`d3hf_covers`; past the window it predicts the next
index after the last one answered, else the window's end), and a miss answered here hands its computed
hashed key to the fill (`d3h_hk_of`). A reader that knows a ring slot's index offers it (`hd_ringh` = index + 1,
`hd_ringk` its raw slot): the fast lane's mark (node/handler_ft.tl) and xe's ring fill (xe/xe_nst_d3.tl
`xn_ring_rd`), both T12+ only, so their indices are the T11 ring's; the index is taken as offered
(the callers hash the slot from it) and TL_D3H_CHECK hashes it again (75, "ring hint differs"); the log
line's "hinted" counts those answers. tests/node/state_disk3/wrap.sh ringidx reads ring slots ahead of the
pointer with their index offered, as xe's fill does: more than a lap of a 64-slot pre-T11 ring a block,
and across the T11 ring's wrap at 3,000,000 (`nonce_dump.py` START), alike with full mode, the canary (the
next index offered) caught. TL_D3H_CHECK=1 recomputes every tuple's hashes
and reads every value it inserts from the store (75 on a difference); TL_D3H_FEED=0 turns it off, 9 is
its canary (every 7th index's hashed key off by a bit: the check mode stops); `d3hf_step` adopts a
finished builder itself, and TL_D3H_WAIT=1 (tests, benches) adopts it at open; the log line adds "fed
ring/seen/refused/bufs". tests/node/state_disk3/run.sh: nonce seeds with the feeder off (answers given),
on at 1 MiB with r3 and on at 32 MiB (entries inserted), alike, and the canary caught. Hand smoke (tests/node/state_disk3/nonce_bench.sh: a 100k-hash
ring, 40 blocks of 2,000 marks, N=3 interleaved, populate on in both): execution 15.9-17.2 -> 11.2-12.5 µs
per mark; ring and seen misses answered on the hot path 80,000 -> 6,000 (the first blocks, before the
first window), 79,024 of each inserted between blocks.

**TL_D3HF_KEEP=1** (off by default): an adoption sets the referenced bit of each window entry it finds or
inserts (`v3t_sref`), and the window counts as resident across evictions and syncs until the slot hand
has moved half the slab's high-water mark since (CLOCK drops an entry only a lap after its bit was set;
`v3t_stat` 12 and 13), so an adoption after an eviction probes only what is new. A wrong guess only sends
a miss to the store. Neutral at 10 GiB, where nothing is evicted (bench box, N=3: `d3hf_step` 0.37 us/tx
on L either way, 94% of each adoption's indices already skipped); not yet measured at 75 GiB.

**Adoptions skip what the last one left resident, and warm the rest** (d3probe, 2026-11-28). A window is
three times the last block's advance plus 1,024 indices, so each index was adopted about three times, and
every adoption probed both its slots again (a hit: two dependent misses; the feeder's inserts were 4.2% of
the serial thread at ~30k tx/s, docs/engine/disk3_profile.md). An adoption now records the run it covered
(`d3hf_rcs`, `d3hf_rcn`) with a mark of the table changes that could undo it (`d3hf_rmark`: evictions,
the tables' syncs, wipe scans); the next adoption starts past that run when the mark is unchanged and the
pointer is inside it (probing those indices again would insert nothing: their entries are resident, and
without a sync the seen table names what it named), and the window it reports covered (`d3hf_covers`)
still starts at the pointer. The rest is probed in groups of 16 whose home cells, then entries, are
loaded first (`d3hf_warm` over store/v3_rt.tl's `v3t_shome` / `v3t_swent`), so a group's index misses
overlap. The log line adds "kept N" (indices skipped). nonce_bench.sh (100k ring, 40 blocks of 2,000):
111,888 indices skipped over 38 adoptions, the same 79,024 ring and seen entries inserted; commit and
between-blocks time per block within noise on this Hand (its table is cache-resident). On the box the
skip only holds while the table stays under its budget: an eviction between two adoptions makes the next
one probe its whole window again (warmed).

**A new hash's seen slot** (2026-11-27): every expiring-nonce transaction reads seen[R] of its new
replay hash R, always zero, which the tables do not name, so it went to the store (~9 us a read on the
bench box: selection's read, and the mark's where selection's fill is not there). The handler notes each seen slot key it hashes
(node/handler.tl `hd_seen_note`: selection's `pr_seen` through `hd_seen_map`, the fast lane's
`hd_ftn_seen_slot`, batched hashes included) in a direct-mapped table of 65,536 32-byte entries (one
store a key in every build); after a seen-table miss `d3h_noted` takes a slot equal to its entry as some
seen[h] and answers it zero (path 2, the log line's `new` count): the table names every nonzero seen
slot, the invariant the ring slot's absent seen answer already rests on. The generic mark (HD_FT=0,
node/pc_lg_nonce.tl) notes nothing and reads the store as before. The state driver notes its fresh
hashes the same way; tests/node/state_disk3/run.sh needs new-hash answers in the nonce runs (every one
checked against the store) and catches the canary TL_D3H_CHECK=2 (every unnamed slot taken as noted).

**In the split mempool process** (node/state_disk3_rds.tl, 2026-11-27): admission (node/adm_fast.tl
`af_admit`, and the handler's mark on pl_exec's slow path) reads seen[R] of every expiring-nonce
transaction there too, a forked reader with no record-table entry for it, so each went through the v2
reader slot (`22% of that process's CPU on the bench box). It now answers a noted seen slot (the caller
notes it, `hd_seen_note`, never inferred from the slot) from the owner's tables in the shared mapping:
the owner publishes in d3h's header page a generation (odd around every seen-table, value and
free-list change, from each sync's start until after the eviction that follows it, and while not held:
builds, offs, the ring come round; never repeated, republished after `d3h_zero`), held, S (the table's epoch when the tables last became still) and P (the ring
pointer they hold). After a record-table miss at its pinned epoch E, the reader takes the tables'
answer (named: the value; else zero) only when the generation it read before the probe is even,
unchanged after it and held, and S <= E; S > E re-pins the view (newer, as for a stamp above E). The
argument (the file's top): the tables are C as of S; a write of x in (S, E] would still be resident
(evictions run inside a sync's odd window), so the miss means none, and the value at E is C's.
TL_D3R_SEEN=0 off, 2 (or TL_D3H_CHECK=1) checks every answer against the store at the same view (75),
3 (or TL_D3H_CHECK=2) and 4 the canaries (generation and held ignored; the epoch bound ignored). The log line "state_disk3: rd seen
answered/named, fell back gen/epoch/unheld, checked/unchecked" prints at the first answer and every
65,536th. tests/node/state_disk3/run.sh: a forked reader (src-tl/tests/d3rs_front.tl) reads while the
owner commits, syncs and evicts at 1 MiB, every answer equal to the store's, an oracle for views
older than the tables (a hash marked after the view, its seen slot evicted, reads 0), both canaries
caught.

## 10. The pipelined store (W3, TL_PIPE=1 with TL_D3_R3=1)

node/state_disk3_pipe.tl (`d3p_`) is node/pipe.tl's store interface on disk3, in every disk3 build (off
unless TL_PIPE=1 at the store's open); a PIPE_PROPOSE=1 disk3 validator links node/pipe.tl over it
(scripts/node-devnet/build-validator.sh). A pending block is an overlay slot whose writes r3 has already
streamed (section 4), so deferring its root costs one close:

- `pp_st_defer(N)`, with N open where build mode would root it (before `ovl_seal`): r3 closed at the
  open block without waiting (`d3s_post`: the sync, `r3_close`), the close's number kept. Refused (1,
  nothing changed: the caller roots at once) with the pipeline or r3 off (v2's roots are made on this thread
  anyway), a deferral already pending, no block open or another number, or a root already known (the block
  wrote nothing since). `ovl_seal(d')` then seals the slot with no root; N + 1 begins after `ovl_open(d')`
  with parent root 0 and reads through the slot (versions, so nothing else is needed); its writes stream
  into r3 behind N's close (r3 closes in order and keeps the last 64 roots, readable in any order).
- `pp_st_attach(N, out)`: `r3_root` of the close (`d3s_take`; it waits only while the workers still
  root it): the slot's sealed root, and the slot kept as v2's next unfinalized layer with r3's storage roots
  (`d3s_keep`, as a seal with its root keeps it) so its finalization is `v2_finalize_kept`, no root. N + 1
  is open on the slot by then, and staging reads visible values: the keep runs with the open block's
  versions hidden (store/v3_rt.tl `v3t_veil`, the open slot's path mark off), so it stages the slot's own
  writes; with no block open (no next block: an empty pool) it is positioned at the slot for the keep and
  back, path marks only; with a block open elsewhere no keep is made (the slot finalizes from staging, two
  closes: section 4).
  `pp_st_ready` is the non-blocking poll (store/r3.tl `r3_ready`); `pp_st_drop` forgets the deferral
  (the close's root is never read), and `pp_st_rename(d', d)` rewrites the slot's digest only.
- Settling, slower and never wrong: a root of a position the deferred slot is on (`d3_close`: a stray
  `state_root`, a parent check), its finalization (`d3_commit1`), an r3 restart (which forgets roots) and
  a close 32 past it (`d3s_post`) take its root first; the attach then returns the root taken. A drop or
  an abort of the slot, or its fork's drop at another commit, forgets it. A write into the deferred block
  after its close (none in the pipeline) marks it stale: the attach refuses (9) rather than give the
  close's root for a different state.
- Counters (`d3p_stat`) and the node's line after each attach: "PD <block> <deferred> <refused> <attached>
  <kept at the attach> <settled early> <dropped> <collections that waited> <us waited> <finalized from a
  kept layer> <r3 restarts> <us in the keeps> <us in the store's commits>" (the last two: the thread's time
  staging attached slots into v2, d3p_keep, and in ovl_commit, so a run attributes the attach's wait_us and
  the F line's fin_us).
- Tests: tests/node/state_disk3/run.sh's pipelined runs (PIPE_ONLY=1 for them alone: the driver's pipeline
  phase with roots out of turn over and at the pending block, against full mode's fake, inline and at 1 and 4
  workers, with r3 restarts every finalization, merges every block, a 1 MiB budget, TL_D3_R3=0, kills;
  canaries TL_D3P_CANARY=1, the keep staged with the open block shown, and 2, a root off by a bit) and
  tests/node/pipe_devnet with VAL_STATE=disk3 VAL_ENV="TL_PIPE=1 TL_D3_R3=1".

### 10.1 One deferred-root path (TL_PIPE against TL_XE_DEFER), and more than one validator

Two deferred roots were built, both off by default: this section's TL_PIPE (node/pipe.tl over the
pp_st_* interface, on main) and xe's TL_XE_DEFER (src-tl/xe/xe_dfr.tl over node/pipe_st_r3.tl, on the
branch wip/xe-defer, not landed).

| | TL_PIPE (node/pipe.tl) | TL_XE_DEFER (xe_dfr.tl) |
|---|---|---|
| What is deferred | block N's state root: posted where build mode roots it (pp_st_defer), taken at the next call (pp_st_attach) | the same, through sr3_post / sr3_take (pipe_st_r3.tl's pp_st_*) |
| Where the wait goes | under N + 1's selection and execution on N's provisional post-state; what is left is pp_attach's wait (PP wait_us) | the same; what is left is the XP line's dfr_wait_us |
| Stores | disk3 over r3 (d3p_, above), full's test fake | the in-memory state with r3 only; over disk3 it stays sequential (xn_dfr_ok 0) |
| Provisional digest | d' (zero state root); the candidate slot and overlay renamed to d at the real seal (pp_st_rename) | the same, plus xe's kept receipts, finalization keep and x3 cache tag |
| BLOCKHASH / EIP-2935 | N's ring cell empty while N + 1 runs on d'; a read of N's hash (tp_bh_guard) executes N + 1 again on d; N + 1's history slot rewritten d' -> d | the same (xdf_again, the xn slot rewrite) |
| Parent hash | N + 1's parent check skipped on d' (imp_b_preal holds the real parent) | the same (imp_b_xdr bit 2) |
| Drops, reorgs | a pending block on another parent, or one that no longer fits the call's extra data, is dropped (pp_st_drop, overlay, candidate) and the call builds at once | the same; the dropped block's refs go back to xe's queue |
| Restarts | provisional blocks are never sent, journaled or finalized: a kill loses the pending block only, and the pipeline defers again after a restart (tests/node/pipe) | the same |
| How peers verify | unchanged: every block sent is sealed with its real root and is the sequential path's byte for byte | unchanged |
| More than one validator | none on main: with vd_n > 1 every view goes to vt_node_propose (TL_PIPE_NET below was built and measured, not landed) | none: lone validator only; its glue sends vd_n > 1 to vt_node_propose, which since dc2b0850 (TL_XE_MULTI on) is no longer xe's multi-validator path |
| Typestate, refinement | BlockPipe tokens (docs/TYPESTATE.md), @refines on the deferred steps, @budget per stage | none |
| Tests | tests/node/pipe (byte-identical chains, BH=1/2, decoys, refusals, restarts), state_disk3's PIPE_ONLY runs, pipe_devnet, tlnet pipe_spec | tests/node/xe_dfr (offline builder, byte-identical chains) |

**The pick: TL_PIPE.** It is the one on main, the one that runs over disk3 (the engine's cold tier), and
the one with typestate, refinement and devnet tests. xe_dfr.tl is a second copy of pp_propose's sequence
written against xe's builder; its store half (node/pipe_st_r3.tl) is already the pp_st_* interface, so xe
should reach the deferred root by sending its seal through node/pipe.tl's steps over that interface, not
by landing its own copy.

Since dc2b0850 a STATE_FILES=xe validator of several proposes through xe's pipeline (TL_XE_MULTI, on by
default) and verifies peer blocks through the x3 kernel (TL_XE_VERIFY=1). That path seals every block with
its real root inline (no sr3_post on main), and wip/xe-defer, written before it, hands any vd_n > 1 view
to vt_node_propose, so it needs a rebase that keeps the deferral off there. With peers xe meets the same
limit as TL_PIPE_NET below: the leader sends only blocks sealed with their real root, so the overlap left
is in the next leader's verification, and on one thread it costs the vote.

**Measured, lone validator at 150k offered** (2026-11-30): an m4-metal-large bench box (EPYC 9254, FRA,
server sv_ogXka9rlX0JdB, governor performance, 48 busy loops 3,572 MHz), main 807f595c (TL_PIPE unchanged
since ced475a6), bloat10gf, CPUS=0-7 MEM_CAP=24G COLD=1, TXGEN_CPUS=8-23 TXGEN_PIPES=4 LOAD_ACCOUNTS=1250
--max-pending 0, scripts/storage/run.sh load, rotated, N=3: STATE_FILES=disk3 (d3) against the same tree
with PIPE_PROPOSE=1 (d3pp, TL_PIPE=1).

| 150k offered, N=3 | d3 | d3pp (TL_PIPE=1) |
|---|---|---|
| Included tx/s, cold | 46,560, 46,729, 47,628 (46,972) | 40,738, 41,658, 41,307 (41,234): **-12.2%** |
| Included tx/s, warm | 48,794, 47,610, 48,650 (48,351) | 41,365, 42,283, 41,774 (41,807): **-13.5%** |
| txgen offered (RPC answered), cold | 50.6-51.1k | 42.9-43.5k |
| Block interval (P lines, mean) / p50 | 308-310 / 278-280 ms | 315-318 / 316-321 ms |
| Cadence wait (pace_ms, mean) | 248-260 ms | 238-251 ms |
| Root on the leader's path, per block | root_us 20.1-21.0 ms | root_us 14.5-14.6 ms, of it the attach's wait (PP wait_us) 17.1-17.2 ms |
| Node CPU, both phases | 828-833 s | 776-781 s |

The pipeline takes ~6 ms a block off the root (20.6 -> 14.6 ms), but the attach still waits ~17 ms, most
of it the keep into the stager (d3s_keep, above), and the node answers fewer sends (offered 43k against
51k), so it includes 12-13% less: the same direction as 3676ce55's -4% at 150k, larger now that plain
disk3 runs ~47k. TL_PIPE stays off by default.

**More than one validator (TL_PIPE_NET, branch wip/w3-pipe-net, not landed).** Votes are on the digest, so
a leader still sends only blocks sealed with their real root; the overlap left is the next block's
execution with this block's root, on the validator that builds the next view's block. TL_PIPE_NET=1 did
that: such a validator verified a peer's block N with its state root posted, not compared (node/import.tl
imp_v_post), sealed N under its own digest, selected and executed N + 1 on it (pp_exec PP_REAL: N's hash
is known, so no BLOCKHASH re-execution and no history slot to rewrite), then took N's root, compared it with
the header and only then gave its verdict, so its vote; the next view's proposal on N took N + 1's root
and sealed it with that view's context. tests/node/tlnet/pipe_spec.sh NET=1 passed on full and disk3
(finalized, digests agree, every transfer, every proposal verified, blocks built in verifications and
proposed, no root unequal), and a canary build (every compared root unequal) refused every such block
(PN ok=0, X code 27).

On AWS (4 validators, us-east-1, bloat 10 GiB, tip20 at 50k with --max-pending 0, both orders; arms:
fd4ce594 = pipelined bundles with TL_PIPE=1, f4344bbf = the same with TL_PIPE_NET=1; runs 46436808394 A
first, 46436835811 B first; scripts/netbench/breakdown.py):

| | A (TL_PIPE=1) | B (TL_PIPE_NET=1) |
|---|---|---|
| Included tx/s, A first / B first | 32,576 / 32,190 | 28,320 / 28,314 (**-13.1% / -12.0%**) |
| Interval p50 / mean (ms) | 376 / 400, 398 / 417 | 516 / 475, 426 / 444 |
| Parent arrival to the next build (pa_ms, mean) | 384, 409 | 471, 442 |
| Proposer's roots (P line, mean) | 11.6, 12.0 ms | 6.0, 6.0 ms |
| Verifications with N + 1 built ahead (per validator) | - | 48-59, ~2/3 of them proposed, 0 unequal |
| In those: N + 1's selection and execution before the vote (p50) / N's root wait after it (p50) | - | 244-287 ms / 2.5-3.3 ms |

It removes what it was built to remove (N's root wait falls to ~3 ms, the proposer's roots halve), and
loses 12-13%: the vote for N waits for N + 1's whole build (~280 ms at the build deadline) to save ~12 ms
of root, and the consensus thread is busy that long. On disk3 the build runs on the validator's thread
(the one-writer table), so the next block cannot run beside the compare and the vote; the overlap needs
the build off that thread (section 12's forked build child) or the root off it, not a reordering on it.

## 11. The stager (TL_D3_STX=1 with TL_D3_R3=1, W1 d3v2)

**On by default in v2 bundles** (scripts/harness/tempo sets TL_D3_STX=1 when unset; the binary's default
stays 0). Bench box A/B at 989bd41c (m4-metal-large FRA, EPYC 9254 at 4.16 GHz, performance governor, bloat10gf,
cold, MEM_CAP=24G, 60 s phases, TXGEN_PIPES=4, N=3 interleaved): TL_D3_STX=0 21,280 / 21,238 / 21,247 cold and
21,035 / 20,578 / 21,147 warm tx/s, cgroup peak 24.5-24.7 GB; TL_D3_STX=1 22,397 / 22,576 / 22,738 cold and
23,288 / 23,100 / 23,873 warm, cgroup peak 25.77 GB (the cap; the cgroup counts page cache; no OOM). Medians
+6.3% cold, +10.7% warm. Not yet measured at 75 or 100 GiB, where r3's base-generation pins (no epoch restarts
under the stager) may matter.

node/state_disk3_stx.tl (`d3x_`). With TL_D3_STX=1 at the store's open, r3 on with forked workers
(TL_D3_R3_W >= 1; inline r3 runs none), the node forks a process that owns datadir v2 from then on, so
the validator's thread does none of v2's staging, layers, union, WAL, bucket records or merges (the
Hand profile below: those were 11% of the serial thread's CPU in a build bench, 18 of its 49 us/tx on
the box, docs/engine/disk3_profile.md). Off by default until a box A/B.

- **Handing.** A sealed slot disk3 keeps (section 4's conditions: r3's last close at it, no destroy) is
  built at its keep into an entry of a shared byte ring (1 GiB NORESERVE, 1024 entries): the slot's own
  writes as `d3_stage_path` would stage them (account deletes and puts, a new code by its place in the
  shared code cache, slots with both hashed keys), r3's storage roots and bucket records of that close,
  its block and root. Its commit publishes the entry (`d3x_publish`; kept slots are a chain from the
  head, so their entries follow the published ones in commit order, and a pop cuts the ring's end,
  `d3x_cut`). A slot finalized from staging (`d3s_fin`: its two closes and the root check stay on the
  validator) is built and published at its commit. No v2 layer is kept: kept slots exist only as built
  entries.
- **The stager** takes entries in order: `v2_abort`, the staging calls, the side table's write horizon
  (`v3p_note_staged`; store/v3_pf.tl's horizon arrays are shared memory now), `v2g_buckets`, then
  started := the entry's epoch, `v2_finalize_given`, the store's root and block, done := the epoch,
  taken += 1 (futex wakes both ways). It owns v2's shared regions (`v2l_set_owner`), forks the merges
  and adopts them, and syncs the WAL itself (the syncer belongs to the node's process). It dies with
  the node (pdeath); a store call that fails sets its code, and the node exits with it (or with the
  stager's exit status, e.g. 119 from a merge's record check; 76 when neither is known).
- **The validator's reads.** It is a forked reader of v2 (node/state_disk2_rd.tl's `sd2r_*` over a
  reader slot reserved before the fork) at a view V that lags the table: a miss (`d3_acct`, `d3_slot`,
  codes) reads through it, and store/v3_rt.tl's eviction never drops an entry stamped after V
  (`v3t_evict_lim`), so a key the table does not hold last changed at or before V. The view moves on
  after each of the stager's adoptions and every 64 commits (`d3x_tick` in `d3_idle`, or again when
  the table stays over its budget; an adoption after the idle at the next block's begin, `d3x_pre` in
  `d3_begin`, before its execution and read-ahead, so no miss pays for it: the stager adopts after
  the idle almost always, since it finalizes what the commit published first; in the driver merging
  every block 0 of ~40 adoptions were seen at the idle, ~48 per 92 commits at the begin and 1-3 by a
  read, against ~40 by a read before), and to the committed head (`d3x_sync`: every entry taken first)
  before reads that must see the head itself: a committed destroy (its account's slots the table never
  read change in the store), `bk_state_has_storage`'s stored-storage checks and r3's rebuild of an
  undone wipe. The head's root and block are the last handed (`d3_head_root`, `sf_store_block`).
- **The split mempool process** pins table epoch E, waits until the stager's done >= E before it takes
  a view, and a miss holds when the stager's started is still E after the read (`d3x_miss_ok` in place
  of `v3t_rd_miss_ok`: the view is then exactly E's). With **TL_D3R_LAG=1** (on in v2 bundles since the
  box A/B: scripts/harness/tempo; bloat75gf cold 25,061 -> 29,317 tx/s, N=2, medians; the binary's default stays 0) it waits for nobody: it pins the table's newest epoch E, moves its view on only to what the
  stager finalized (done d before the move, started u after it), and a miss holds by
  `v3t_rd_lag_ok` (store/v3_rt.tl "forked readers whose store view lags the table"): every key a
  committed block changes is resident at the commit and eviction drops only entries stamped below its
  limit (the validator's view + 1, published at header word 32), so a miss read from a view holding every
  block up to d is E's value when limit - 1 <= d, u <= E, the index's move sequence (header 16, odd while
  a fill moves index cells; eviction's, before the cuckoo index) was even and unchanged around the probe
  and the read, and for a slot no wipe
  committed past d (header 24). Otherwise it pins newer and moves the view on, waiting for the stager
  only when the limit or a wipe passed every finalized block (`d3r_lag_view(need)`). has_storage's
  stored storage root still reads at E exactly (`d3r_exact`). Why: on the bench box at 75 GiB
  (docs/engine/disk3_profile.md "10 vs 75 GiB") the mempool process spent 10-23% of its time in
  `d3x_pin_wait` and its RPC stalled 0.9-1.8 s at each of the stager's merge adoptions (every ~10 s),
  4.7-6.6 s of intake lost per 60 s phase against 1.9-3.4 s at 10 GiB. Tests: tests/store/v3_rt.sh's
  lagging reader (READER=2: a ring store finalized behind the table, the owner's eviction limit at a view
  behind it) and directed reads (READER=3: the reader and the owner pass one turn at tests-only park
  points, store/v3_rt.tl `v3t_pt`, so each race happens on every run, with the reader's exact counts
  asserted): a probe parked after its key's home header while a fill moves the key to its other bucket
  (canary 8, the move sequence ignored), a lagging miss below the limit (canary 7) or behind a
  committed wipe (canary 9) parked before its store read while the stager finalizes, and a probe while
  the fill is parked inside its move (canary 14, the odd sequence's wait ignored), each caught at
  every seed; tests/node/state_disk3/run.sh's stager runs with the split mempool process and
  TL_D3R_LAG=1.
- **r3 makes no epoch restarts** while the stager runs: they would fork workers that read this
  process's summaries, which no longer follow the store. After an adoption that loaded a trie at a new
  depth no bucket records are handed (v2 rebuilds those buckets). Without restarts the workers' resident
  tries grow with every key the run touches: under the cold-heavy load (every transaction pays a
  never-touched holder) on the bench box (7d5eed04, bloat10gf, MEM_CAP=24G), each of the 4 workers'
  private memory grew 1.2 -> 4.5 GB in ~100 s, and the memory cgroup killed the node at ~243 blocks.
  Since 32bd412c, r3 restarts past TL_D3_R3_MIB per worker, with the workers forked by the stager
  (docs/engine/r3_bound.md).
- **The ring's pages given back** (`d3x_reclaim`, between blocks): every entry the stager took is dead,
  so once TL_D3X_PUNCH bytes (default 64 MiB; 0 off) below the oldest entry not taken have passed,
  their shared pages are removed (MADV_REMOVE), and 64 MiB ahead of the head are kept present (or twice
  the last entry's size when that is more, at most a quarter of the ring; each pass fills at most 16
  MiB or that much; the first window at the open, before anything forks), so the block path's entry
  writes fault no page (it replaces d3x_ahead, 59c86558, which populated only the first lap). Not while
  a build child is armed (it may copy entries that committed and were taken since its arm). Before,
  the 2 GiB ring was resident whole after its first lap (shared memory counts against the memory
  cgroup); the ring is 1 GiB now, resident only for the entries not taken yet and the window, and the
  "stx" line counts the bytes given back (punched=).
- **The merge's pages read ahead** (`d3xw_*`, TL_D3X_WARM, default 1; 0 off). When a finalize forks a
  merge the stager forks a warmer: it routes every slot of the layers the merge takes to its FS index
  position (as v2_rewrite routes), marks them in a bitmap and reads them in index order, the order the
  merge rewrites them, in io_uring batches of 256, at most 65,536 pages (256 MiB) ahead of the merge's own
  read syscalls (/proc/<merge>/io syscr) and skipping pages the merge passed. It reads into its own buffer,
  writes no shared word and holds no reader slot; it stops after the batch that sees an adoption. Mode 2
  reads every page at once in layer order (a direct-mapped filter against repeats). Why: in the 75 GiB warm
  phase under MEM_CAP=24G the cgroup's anon (~15 GB) and shared memory (~9 GB) leave 0.3-2 GB of page
  cache, so each merge re-reads the ~175k pages (~700 MB) its predecessor wrote, one synchronous 4 KiB
  pread at a time. The block path does not read them (the validator's main thread: 0 major faults, ~20 B/tx
  read), but a slow merge makes v2m_after hold the stager (its layer bounds), entries wait in the ring and the
  block path's seal waits for it (seal 1.5 -> 7.5 us/tx, single stalls of ~16 s). Mode 2 read each page ~4
  times (the filter misses) and evicted the first before the merge reached them: its merges still took ~22 s,
  57% in D state. Box A/B (m4-metal-large, EPYC 9254 at 4.15 GHz, performance governor, bloat75gf, disk3,
  MEM_CAP=24G, CPUS=0-7, 150k offered, TXGEN_PIPES=4, TXGEN_CPUS=8-23, 90 s phases, N=3 interleaved, main at
  3ba84243): off 44,453 / 45,790 / 44,420 cold and 43,663 / 43,708 / 42,974 warm tx/s; on 44,517 / 45,045 /
  44,618 cold and 44,655 / 44,776 / 44,562 warm. Medians: cold +0.4%, warm +2.3% (every on run above every off
  run). The warm phase's merges: median 6.4-6.5 s, 38-41% of samples in D state, off; 3.1 s, 6-10%, on. Device
  reads 1,041-1,184 B/tx warm off, 701-1,503 on. xe over disk3 at the same settings is OOM-killed in the warm
  phase on main with or without it (exit 137); the bisect points at 3847246d (admission's fast path from T14:
  ~16% more admitted, a1b957b5 survives with 49.2k cold / 46.5k warm). Tests: tests/node/state_disk3/run.sh
  runs the stager with merges every block at TL_D3X_WARM=1, 2 and 0, alike, each warmer printing its line
  "state_disk3: merge read-ahead pages P batches B ms T skip S naps N".
- **The ring resident** (TL_D3X_RING=N MiB, 64..1024, default the record budget's MiB / 16 within 512..1024:
  640 at 10 GiB; 0: given back as above). One block's entries and the kept chain must fit in it
  (`d3x_room` exits 95 when they cannot), so a node whose blocks carry many more transactions than the
  box's ~30k sets it higher or a larger budget. The ring
  wraps at N MiB of its mapping, populated whole at the open before anything forks and never given back,
  so `d3x_reclaim` does nothing and entry writes fault no page; N MiB of shared memory stay resident. Bench
  box (xe over disk3, 150k offered, bloat10gf, N=3 interleaved, this lane's knobs against none):
  `d3x_build` 1.01 -> 0.20 us/tx on L, `d3x_reclaim` 0.24 -> 0.
- **The shared index** (TL_V2_SHX, default 1; store/v2.tl `v2sx_*`): a view advance to a new generation
  reloaded both page indexes on the validator's thread (`v2_rd_load`: every chunk page read, checked and
  copied, ~30 ms a generation at 10 GiB). The stager loads the same chunks at its adoption and copies its
  directory and chunk buffers into one of three banks of shared memory mapped before its fork
  (`d3x_sx_pub` after `v2_finalize_given` and `d3x_r3_settle`); a reader moving to that generation
  points `v2x_dir` and `v2x_cb` at the bank (`v2sx_install`) after checking every directory record (both
  keys, page id, checksum) against the meta chain it parsed itself, and a generation with no bank loads
  as before. A bank is rewritten only when its generation is below every pinned reader slot's but r3's
  workers' (`d3x_sx_min`; those the stager forks read through its own index, those forked at the open
  predate the banks): a reader pins a generation before it installs its bank, a forked child inherits
  its parent's pointers with a slot pinned at that generation or older, pins only grow, and a bank is
  written whole before its state word names it, so no process reads a bank being rewritten. An advance
  an adoption asks for (`d3x_pre`, `d3x_tick`, `sd2r_begin`) waits up to 250 ms for the stager to have
  handled the newest generation (`v2sx_view_ready`), so it takes the bank. Memory: three banks of the
  index's size (~80 MB each at 10 GiB). Bench box (xe over disk3, 150k offered, bloat10gf, the same
  binary with TL_V2_SHX=0 and 1, N=1 and N=2): `d3x_pre` 0.68 -> 0.53 and 0.46 us/tx on L, the indexes'
  share of `v2_rd_load` 1.07 s -> 0.61-0.64 s a minute, with 12 of ~31 generations taken from a bank:
  the split mempool process (TL_D3R_LAG=1) keeps its slot's pin generations behind the validator's, so
  every bank is soon at or above it and the stager skips the rest (sxskip). Beside the index a view
  advance pays the meta chain's parse (~28 ms at 10 GiB) and the layers' union and pins (~35 ms): see
  the memory line's ldm_us and view_us.
  **TL_D3R_SXOWN=1** (default 0, until a box A/B): the slot the node reserves for the split mempool
  process at the open is pinned at the open's generation until that process makes its first state call,
  and later at whatever generation it last moved to, so an idle mempool process holds every bank. With
  the knob (`d3_sxown`, read at the reservation, before the stager and the mempool process fork, so
  both see it) that process installs no bank (`v2sx_refuse`: each generation it moves to loads into its
  own directory and buffers, as before the banks), an index it inherited from the node that is a bank's
  is loaded again in `d3r_start` before any read (nothing in it read the store before), and the stager
  leaves its slot out of the bank rule (`d3x_sx_min`). Its miss path checks it holds no bank
  (`d3r_miss_ok`, exit 98). Tests (tests/node/state_disk3/run.sh sx_runs, SX_ONLY=1): with the mempool
  process idle (no split prefetch) the banks were published for 3 of ~62 adoptions (skip=59); with the
  knob 62 were published, none skipped, 56 installed by the validator, runs alike; busy alike too; canary
  TL_V2SX_CAN=3 (the mempool process installs banks all the same) caught by the miss check.
- **Memory line**: every TL_D3_MEM idle passes between blocks (default 64; 0 none) "state_disk3 mem:
  r3 MiB s max m table MiB t budget MiB b ring MiB r freed MiB f pinned p skipped k": r3's workers'
  trie nodes in use (r3_wstat 7, 128 bytes a unit) summed and the largest worker's, the record table's
  entries and its budget, the stager ring's bytes not taken yet, and given back so far, the entries the
  latest eviction pass walked past pinned (v3t_stat 12 and 13) and the idle passes skipped (14). Then "state_disk3 L: commits= pre_us=
  build_us= reclaim_us= c1_us= hf_us= x_us= commit_us= views= view_us= sxi= sxf= sxb= ld0_us= ldm_us= ldi_us=
  sxpub= sxskip= hfb= hfk= hfr= minflt= majflt= pop_mib=": the validator's us so far in `d3x_pre`, `d3x_build`, `d3x_reclaim`,
  `d3s_commit1`, `d3hf_step` and `d3_commit_to` (its idle included), its view advances and their us,
  the shared index's installs, loads without a bank and banks refused, `v2_rd_load`'s us in its reset,
  meta chain and indexes, the banks published and generations skipped, and the feeder's buffers adopted,
  indices skipped as resident and entries inserted, and the validator process's minor and major page
  faults so far (/proc/<pid>/stat fields 10 and 12, `d3x_pfld`) and the record table's MiB populated
  (`v3t_populate`): divided by a load's included
  transactions, each stage's us/tx on L, and over commits= its faults a block.
- **Timings** (A0 of docs/EXEC_ENGINE.md idea 6; no behaviour change but the one below). The stager watches
  each merge child it forks (`d3x_mwatch`, each turn of its loop and before each entry: /proc/<pid>/stat for its
  state and CPU, /proc/<pid>/io for write_bytes, counted as the child dirties pages, final once it is a zombie) and
  adopts a child it saw end before the next entry, timed (`d3x_adopt_pre`; `v2m_after` would adopt it at the end
  of that entry's finalization, so the order of entries and adoptions is the same). A child that ends during a
  finalization is still adopted there (counted as adin, untimed). With **TL_D3X_LOG=1** (default 0) the stager
  prints one line per entry, "X n=<block> q=<entry> lag=<entries waiting> fin_us=<the entry's staging and
  finalization, adoption included> gap_us=<since the last finalization> ad_us=<its timed adoption, 0 none>
  w=<unix ms>", one per merge child it reaps, "X merge n=<store block> k=<layers> dur_ms=<fork to exit as seen>
  wb=<bytes written> cpu_ms=<user + system> exact=<1: read as a zombie> w=", one per restart it settles, "X settle
  q=<entry> wait_ms=<a merge in flight waited for; stream: the fork to the validator's hold> merge_ms=<the in-line
  merge> k=<layers> mode=<0 merge, 1 stream> w=", and the mempool process one per pin that waited 10 ms or more,
  "X pinwait ev=<epoch> ms= w=" (every wait's ms summed on its "rd" line as pinwait_ms=). Each line is one write;
  the P lines' root_us gives each restart block's root.
- **TL_D3X_SETTLE=stream** (A1; default merge). A restart under the stager forks the new workers over the pages as
  they are, at generation G, instead of merging every layer first (`d3x_r3_settle`, 5.3-8.4 s in box runs): the
  stager publishes G (D3X_R3G), forks, answers P = q, and takes no entry and adopts nothing until the validator
  holds its store (D3X_R3HELD). The validator moves its view to the stager's newest (`d3x_advance`: every entry
  before P, generation G; exit 74 with error 124 when the view is not that store), holds it (its reader slot pins
  the layers and the pages), streams the finalized layers above the pages into r3 (`d3x_r3_layers`, store/v3_r3p.tl
  `v3p_catchup`, as a restart without the stager does, section 4), then the entries from P (`d3s_xcatch`). A merge in
  flight goes on beside the restart: it writes only pages no superblock names, and the workers' slots pin G. Tests:
  the stager restart section at 1 and 2 workers and with a merge forked every block, alike to full mode; canaries
  1 and 2 in both modes and 4 (the newest layer not streamed) caught.
  Box A/B (docs/REAL_STATE.md, "Stager timings and the streamed settle", N=1 per cell): **it fails, and merge stays
  the default.** The settle drops from 2.8-7.7 s to 0.05-0.39 s, but the restart block's root does not: cold-heavy
  at 10 GiB 8,406 tx/s against merge's 9,605, restart roots 4.3-11.3 s against 4.0-9.5 s, block p99 7.1 s against
  0.57 s. At 75 GiB with TL_D3_R3_MIB=512 it collapses (cold 442 tx/s against 2,186): the catch-up puts up to K
  finalized layers (k = 14-49 at the restarts) into the new workers' pools, which then pass the budget at once, so
  r3 restarts every block. A restart's root is the workers' catch-up and rewarm, not the merge; under 1 s needs r3
  bounded without restarts (docs/engine/r3_bound.md), not a faster settle.
- Counters: the line "stx built= kpub= fpub= cut= drains= advances= waits= bytes= stms= rec= taken=
  xrest= xcat= unreaped= punched= padv= views= viewus= radv= radvus= adopts= adms= admax= adin= merges= mergems=
  mergemax= mergemb= mergecpu= settles= settlems= settlemax= gapmax=" after r3's (`d3s_report`):
  padv the views moved at a block's begin (`d3x_pre`), views and viewus every view advance and the us
  in them (`sd2r_advance`), radv and radvus those a read made (`sd2r_begin`). The node prints the same line, prefixed "state_disk3 ", after each
  "state_disk3 mem" line (every 64 blocks; `d3_memline`).
- **Forks of the validator** (W1, read off the code and tests/node/tlnet/verify_net.sh). At startup only:
  r3's workers (store/r3.tl `r3_fork_workers`), the stager (`d3x_open`), the nonce feeder (node/state_disk3_hot.tl),
  the split mempool process (node/spv.tl), sender recovery workers (node/voter.tl `vt_vs_start`), receipt
  classifiers (node/propose.tl `rcw_fork`), RPC front workers (node/rpc_workers.tl), the metrics process
  (node/val_harness.tl `vh_go`) and the sender (net/peers.tl, TL_NSEND=1). While it runs, only without the stager:
  the merger (store/v2_merge.tl `v2m_fork` under `v2m_after`, from `v2_finalize_kept` and `v2_finalize`: every 32
  finalized layers, `v2w_kk`, or past the layer budget or a quarter of the ring), r3's restarts past TL_D3_R3_MIB and,
  with TL_D3_R3=0, v2's root workers. With the stager (every v2 bundle, scripts/harness/tempo) those are the
  stager's own forks (`v2m_fork`, its warmer `d3xw_after`, `d3x_r3_fork`), and the validator forks nothing after
  startup. Never on a running node: TL_PAR's workers and vpx (`if_par_veto`), the speculative child (disk3 builds
  inline), the build child and verifier workers (sections 12 and 14: only their test drivers arm them); xe's forked
  reader (D3_XE=1) forks at the open. No MADV_DONTFORK around the merger: it reads the validator's v2 state copy on
  write, the store's private mappings (v2's level arrays, V2_LVB, the largest) held ~42 of the validator's ~57 MB
  dirty in verify_net's run and the program image's BSS, which every child needs, ~13 MB, against 1.5 MB in the
  node's own large mappings (its "node: pool" lines), so leaving those out would spare at most ~400 faults a merge
  (~12 a block). verify_net.sh now runs disk3 as the harness does (TL_D3_STX=1, TL_D3R_LAG=1).
- Tests (tests/node/state_disk3/run.sh, the stager section): every G, E, R and C line alike at 1 and 4
  workers with the store's root after every commit the head's (the driver's check, after the stager
  took every block), most blocks from their keep, 48 of 48 pipelined; inline r3 runs none; merges every
  block and every 32 with every merge checking the records (TL_V2_RECHECK=1); a 1 MiB budget; the split
  mempool process (TL_SPLITVAL=1 TL_V3_PF_SPLIT=1 at TL_V3_PF_BLK 1 and 0); the pipelined phase; the
  nonce workload with TL_D3H_CHECK=1, destroys of the precompile too; kills and reopens; canaries (a root
  off by a bit, a record off by one with exit 119, the attach's keep with the open block shown) caught.

## 12. The forked build child (W1 d3child, node/state_disk3_kid.tl)

The next leader's build of block N+1 runs in a forked child on top of P (a sealed, verified block not
committed yet, possibly several pending slots above the committed head), as pr_fx_child does on full state,
and leaves its block's write set for the validator to load. W3 owns the glue (pr_fork, the take); this is
the store's side. The child reads as a forked reader (section 3.1) whose private overlay holds, as a base
layer below its journal, the writes of the path from the committed head to P.

**The API for W3** (all on disk3 builds; full mode keeps its own ovl_dump/ovl_load):

| Where | Call | Semantics |
|---|---|---|
| validator, before the fork | `d3c_arm(d32: u64) -> D3cArmed` | P's digest (0 or the head's: the committed head). The validator must stand at P (`ovl_open(P)` or right after sealing P) with no block open, or an empty one. Returns the child's token (its v2 reader slot id + 1), or 0: refused, build in this process (a child still armed, P not where it stands, a path longer than the table's slots, an export that does not fit, no free reader slot). Cost: the export of path slots the stager's ring does not hold (none when every pending slot was kept with the stager on). |
| child, right after the fork | `d3c_claim(a: D3cArmed) -> u64` | Claims the reader slot (`d3r_start`, `v3t_rdhold_set`) and preloads the base; returns 0 or exits (81 the ring moved under the copy, 83 not armed or a malformed op, 84 the base does not fit the overlay). Then: `state_begin_block(N + 1, 0)` (the parent root is not checked in reader mode), execute, `ovl_seal(d)` (it records the digest; the block stays the overlay it dumps), `ovl_dump(d or 0, out, cap)`. Never `ovl_open`/`ovl_home`/`ovl_drop`/`ovl_commit`/`bk_state_commit` (93); `state_root` answers IF_UNAVAILABLE (the validator roots: its r3). A has_storage it cannot answer exactly exits 82. |
| validator, after the fork | `d3c_park(a: D3cArmed, pid: u64)` / `d3c_unarm(a)` | The child's pid parked (fork ok) or the slot given back (fork failed). |
| validator, once the child reads no more | `d3c_reaped()` | Reaped, or it published its write set (it reads nothing after): the slot unpinned and free for the next arm. |
| validator, the take | `ovl_open(P)`, `state_begin_block(N + 1, root(P))`, `ovl_load(p, n) -> IF_OK/IF_INVALID`, then root (r3 close) and `ovl_seal` | Applies the write set to the open block through the table's write calls (journaled, streamed into r3, kept by the seal). IF_INVALID: a bad record, no block open, another process, or a child a commit off its path tainted (`d3c_ws_ok() == 0`): drop the block and build in this process. |

**The claim's view.** The child's claim (`d3r_start`) takes a view of the store; it loads the v2
index again (`v2_rd_load`, a whole generation's chunks) when the store's generation is not the one
whose parsed index it inherited. `d3c_arm` first moves the validator's own view on after any
adoption since (`d3x_pre`, as at a block's begin), so the child inherits the current index; an
adoption that lands after the fork (while the claim waits for the stager to finalize the pinned epoch)
still makes the child load it. The driver's "kid" line counts it: claim_us (the claims' view, us) and
reloads (claims that loaded another index): 1-8 of ~70 claims before, 0 after, in the driver merging
every block.

`d3c_child()` is the parked pid, `d3c_stat(i)` the counters. The token is session D3cKid (made only by
`d3c_arm`, which refuses while one is armed; ended once per process: the child's claim, the validator's park or
unarm; a parked one comes out only to be released, by `d3c_reaped`), so a second claim from one arm is 123 and a
claim of an unchecked arm 127; only the session's steps write `d3c_tok` (122).

**The base.** For each slot of the path, oldest first: a kept slot at its bottom with the stager on hands
its ring entry (section 11: built at its keep, staging ops with raw keys, in shared memory mapped before
any fork), whose ops the child reads straight from the ring through a 192-byte scratch (no copy: the ring's
pages are shared, a copy's would fault in); the rest (no stager, a slot not kept: a destroy, a root not from
r3's close at it, another fork's chain) are exported by the validator at the arm into a private buffer the
child inherits: every account they wrote once (a delete first when the position's newest wipe of it is
theirs, then its value at P when it exists), then every slot they wrote once at its value at P. Kept slots
are a chain from the head, so the ring part is a prefix of the path and the export its suffix; applied in
that order with write positions that only grow, a delete (a wipe in the overlay, `d3r_base_del`) zeroes
every slot of the account the base does not hold after it. In the random workload's runs about 25% of path
slots came from the ring with the stager on (31 of 104 in seed 1; the rest are the random parents' forks).
After applying the ring ops the child checks two words the validator publishes before it writes the ring:
the lowest position a cut moved the head back to since the arm (`d3x_kid_arm` resets it; a cut of another
fork's kept slots above the child's entries does not stop it) and the ring's write end (`D3X_HMAX`,
before every `d3x_app`, and up to 64 KiB ahead of the slot ops `d3x_build` writes in place, `d3x_rsv`, once
that much room was checked). Bytes [s, e) of its entries were not rewritten when no cut went below e and the write
end is within a ring's size of s; else exit 81, and the validator builds in its own process. A malformed or
oversized op in a ring entry checks the ring first (81 when it moved).

**The reader's overlay with a base** (node/state_disk3_rd.tl): base records carry written word 1, the
block's writes 3 (bit 1: ovl_dump's records); the overlay is read with a base held even outside a block
(`d3r_ov`); a block's end undoes its journal and drops only the records it made (`d3r_to_base`: no base
record's probe chain runs through a cell made after the base). The index is sized for the base
(`d3r_base_begin(nops)`, section 14): a base leaves the block 32,768 accounts and 131,072 slots, and fits
up to 229,376 accounts and 917,504 slots (84 past it; before, it had half of 65,536 / 262,144).

**The write set** (`d3r_dump`): node/state_full.tl's records (kind 1 account 144 B, kind 2 slot 96 B, kind 3 code
48 B + the code padded) plus kind 4 (8 kind | 24 address) for an account the block destroyed, first; kind 3
for a code the block set that the shared cache does not hold, before its account; then each slot the block
wrote that reads its value (one written before the block's own destroy of its account reads zero, which
the kind 4 gives). Full mode's ovl_load refuses kind 4, so a disk3 write set never loads there. `ovl_load`
applies kind 4 and kind 1 with exists 0 as a destroy (of an account that exists), kind 1 as `d3s_aput`, kind 2
as an sstore (nothing when it holds the value), kind 3 into the shared cache after checking its hash.

**Soundness.** The child pins a committed epoch at its claim and at its block's begin, and a newer one when
a value it reads is newer. Nothing but P and the slots below it commits while it is armed: `d3_commit1(x)`
calls `d3c_commit(x)` first, which lets the path's slots commit oldest first (slot and digest as the arm
recorded them) and otherwise kills the parked child (SIGKILL, before the commit writes anything) and taints
it (`ovl_load` refuses until the next arm), so W3 need not remember. Every epoch the child can pin is then a
prefix of the path, whose writes the base shadows with the same values (a committed wipe zeroes committed
values of slots the base does not hold; the base's wipe zeroes them too). Eviction and the stager's lagging
view only change where a committed value comes from (the forked-reader rules of sections 3.1 and 11), never
which committed values exist up to the pin. Codes the path set are in the shared code cache before the
fork. has_storage (EIP-7610): the reader answers from the overlay (base and block), the visible wipe and the
stored storage root; over slots the overlay zeroed with stored storage left, or a zero (unknown) stored root
from a given finalization, it would need the store's slots listed, so the child exits 82 there (`d3c_inexact`;
0 of ~140 children in the gate's seeds, 1 in seed 4's dropped-wipe canary run). A block whose write set
would carry an account left absent without a destroy (no write call makes one) dumps nothing.

**Tests** (tests/node/state_disk3/run.sh `kid_runs`, KID_ONLY=1; src-tl/tests/d3c_front.tl drives
drivers/node_state_disk.tl's random phase, whose `d_kid` full mode answers 0): TL_D3C_T=1 builds half the
blocks opened 1-3 pending slots above the head in a child and loads them (68 and 75 per seed at 300 steps),
alike with full mode under v2's roots, r3 inline, the stager at 1 worker and at 2 with a 1 MiB budget;
TL_D3C_T=2 forks watchers that read all 17k keys the workload can touch, three rounds each, while the
validator goes on (its path's commits, evictions, drops; 14-19 alike per run, 4-7 killed by a commit off
their path); any child exit but 0, 81, 82 fails, so no child reached the table's writes (92) or r3's stream
(100). Canaries: no base (TL_D3C_CAN=1, 3 of 3 seeds and their watchers read bad), the base's wipes dropped
(2, seed 1), the ring moved (3: every child with ring entries stops 81, alike), a table write (4, 92), r3's
stream (5, 100).

**Smoke** (this Hand, shared and noisy: ratios only; TL_D3C_BENCH=10000: chains of 1-3 blocks of 10,000
writes each from the head, N=3 interleaved rounds). With the stager (every slot a ring entry): the arm 4-23
us (no export), the child's base 2.8-7.0 ms for 1 slot (9.6k ops), 4.1-9.2 ms for 2, 5.7-12.3 ms for 3
(28.9k ops): about 0.2-0.3 us per op past a fixed ~2.5 ms, the first-touch faults of the overlay's
index (4 MiB of slot cells; the private pages are new in the child). Without the stager (export): the arm
1.2-3.1 ms per 10k-op slot on the validator (the export walks the slots' version lists), the child's base
2.6-3.1 ms for 1 slot, 4.4-5.7 for 2, 6.1-7.4 for 3. The index first: an index sized to the base (or huge
pages for it) would take most of the fixed part.

Next (W3's glue): call `d3c_arm` where pr_fork forks (after sealing P), `d3c_claim` in its child before the
first state call, `d3c_park` after the fork and `d3c_reaped` in pr_fx_reaped / pr_fx_end (or once the child
posted), and `ovl_load` in the take; lift if_par_veto for that fork only (sb_store_load sets it for every
fork).

## 13. The xe seam: disk3 as xe's cold tier

The in-memory execution engine xe keeps the tip of every key it touches in its own arenas, so disk3 makes no
versions for its blocks. store/v3_rt.tl carries what that needs from the record table:

- **The xe mark** (word 0 bit 4, `V3T_XO`; the change count moved to bits 5-27). `v3t_xo_mark_a` /
  `v3t_xo_mark_s` mark a resident entry when xe loads the key; from xe's first write until it hands the key back
  the entry's committed value is stale. Marking a slot makes its account's stored-storage mark unknown (1 -> 0),
  since xe may write that account's storage. The hand-back (`v3t_xo_rel_a`, `v3t_xo_rel_s`, once the stager
  finalized the key's last write) writes the final committed value, clears the mark and stamps the table's epoch.
- **Eviction** never drops a marked entry (`v3t_evict_s1`, `v3t_evict_a1`).
- **Forked readers** take a marked entry as a miss (`v3t_rd_a`, `v3t_rd_s`), answered by the store at the
  pinned epoch exactly: after such a probe (`v3t_rd_xo`, cleared by `v3t_rd_xo_clear` before each probe a
  lagging view may answer) `v3t_rd_lag_need` asks a lagging reader for the view at its epoch itself, because the
  lag rule's premise (a key not resident last changed below eviction's limit) does not hold for xe's keys.
- **Commits** without overlay slots: `v3t_xe_commit` moves and publishes the table's epoch; `v3t_xe_wipe`, before
  it, zeroes a destroyed account's resident slot entries and publishes the wipe with that commit.
- **The nonce ring's tables are off** (section 9; `d3h_open` takes off 13 when `d3_xe_on`): xe holds the ring
  and seen slots it writes, their entries xe-owned, so `d3h_sync` would copy stale committed values into the
  tables, and a forked reader's seen answer (node/state_disk3_rds.tl) follows a probe that missed an xe-owned
  entry, so it would skip the miss rule above. xe answers those slots from its arenas.

Tests: tests/store/v3_rt.sh's xe runs and canaries 11-13 (section 8).

**The seam** (node/state_disk3_xe.tl, linked with D3_XE=1; node/state_disk3_xestub.tl otherwise): xe's leader L
calls it as the record table's owner, r3's producer and the stager's publisher; the contract (ownership,
hand-over, write-set format, commit and watermark, fork switches) is [state_iface.md](state_iface.md). Keys:
`d3_fill_ahead` / `xc_fill` make an entry resident and mark it, `d3_release` / `d3_release_acct` hand it back,
`d3_read` reads a committed value without inserting. r3: `d3_r3_range` streams finished slices, `xc_block` the
rest of a range, `xc_undo` a range's old values (rebuilding the accounts it destroyed), `d3_xe_close` and
`d3_xe_root` close and root. Blocks: `d3_block_ws` registers a range in O(1), `d3_commit` hands it to the
stager (which stages it from xe's ring and key table, `d3e_stx_stage`, and stops, 95 with its message, at a
kid xe freed in a block before the one it stages: xe may give such a kid to another key once the watermark
reaches the block it was freed in, `xk_reusable`), and zeroes the resident slots of the accounts its range
destroyed (`d3e_wipes`: it reads ring entries only inside that range and keeps only the destroy notes past it,
since every block still pending starts there; more notes than its 65,536 between two commits stop the commit,
77), `d3_xe_drop` forgets one,
`d3_xe_committed` is the watermark. Tests: tests/node/state_disk3/xe.sh (drivers/node_state_xe.tl against
STATE_FILES=full: every root and commit alike at 1 and 4 r3 workers and with a 1 MiB budget; canaries
TL_D3E_CAN=1, a slot staged under the next kid's keys, and 2, xc_undo leaving r3's streamed mark at its
range's start so that a sibling re-applied after a switch streams nothing: the seam's first version did
that, and this test found it; 4, an undo of a rejected block's range that streams none of its old values; and 6, from
tests/d3xe_seam.tl, a committed block's kid freed in the block before it, which the stager's check must stop by
name).
**Rejected blocks**: L may close and root a block, then refuse it (its root mismatched, or a transaction was
invalid) and undo its range with `xc_undo` without ever calling `d3_block_ws`. The undo rebuilds the
accounts the range destroyed at its parent, which for a range no pending block holds is where r3 stood
before it (`d3e_r3pos`: set by `d3_block_ws`, by `xc_block` re-applying a pending block's range, and by
an undo); xe.sh rejects one new block in six before the block taken on that parent (J lines, alike with full
mode), and the seam's first version, which rebuilt such accounts at the committed head, failed it
(bugrev/xe_reject_undo_tip).
**Fills fed by a forked reader** (`d3_fv_*`): L posts the kids it will fill (`d3_fv_post`: a request ring in
shared memory mapped by `d3_fv_open` before the fork, L the one writer of it and its head; the reader sleeps on
the head's futex). A forked process holding a reader slot L reserved (`d3_fv_reader(slot)`, then `d3_fv_loop` or
`d3_fv_serve(max)`) reads each key from xe's key table and its committed value through the reader protocol
(`d3r_cacct` / `d3r_cslot`: xe-owned entries and misses from the store at the pinned epoch exactly), and writes an
answer (kid, the key as read, the value, the epoch it holds at; a slot's owner account too) into the answer ring,
the one writer of it and its head. `d3_fv_take` (L; `d3_fill_ahead` calls it first) skips an answer whose kid
names another key now or whose key is resident, and inserts the rest as committed entries when the epoch rule
holds: the lag rule of section 3.1 at L (`v3t_rd_lag_need`): every key a commit changes is resident while it
changes (xe holds what it writes, and an xe-owned entry is never evicted), so a key not resident last changed
below eviction's limit, and an answer at ev holds when ev >= the limit - 1 (the table's epoch without a limit)
and, for a slot, no wipe committed after ev. The fill then probes, hits and marks as before; keys without a usable
answer take the old paths (admission's batch, the miss path). L reads no device for them: it copies the answer,
probes and inserts. Hand smoke (5 shared vCPUs, warm page cache, the driver's 520 keys made non-resident, 9
rounds, `node_state_xe 1 1 store 0 9`): L's time per filled key 1,750-1,790 ns by the miss path against 500-1,000
with the reader's answers (take 360-840 of it, the probe and mark 145-295), and 850-1,540 by admission's batch
(TL_V3_PF=1) against 590-1,240; on a device the old paths' reads cost the device's latency on L, the reader's
none. **A slot miss under an account xe holds** reads the store (`d3_scold`): an xe-owned account entry keeps the
committed fields from before xe's first write, so its absent or empty-storage mark says nothing about the
slots xe since wrote; the evict-all runs below found it (bugrev/xe_slot_owner_xo). Tests: xe.sh's evict-all
runs (TL_D3E_EVALL=1: `d3_xe_idle` evicts every entry eviction may drop, so the seam's fills and the reader's
answers meet evicted keys; TL_D3E_FVCHK=1: every answer inserted is compared with the store at the committed
head) alike with full mode, answers inserted and answers the rule refused (the driver posts every account key
every 30 steps and then takes no answer for 20 steps), and canary 5 (answers inserted without the rule) caught.

**Budgets** (tl0c's `@insns`, docs/ARCHITECTURE.md "Static instruction budgets"): today's static bounds on the seam's per-key and per-entry paths in the largest build that links it (the D3_XE=1 validator), each only ratcheting down: `xc_fill` 1,461, `d3e_fill1` (one key of `d3_fill_ahead`) 1,795, `d3_release` 752, `d3_release_acct` 982, `d3e_r3_one` (one entry of `d3_r3_range`, `xc_block`, `xc_undo`) 2,585, `d3_block_ws` 725 (the parent's lookup and one put in the pending blocks' digest index, node/state_disk3_dix.tl: an open-addressed table keyed by the digest's first word, a seeded home, at most 3 cells from it, a 4-key stash; was 189,602, a scan of the 1,040 pending slots; tests src-tl/tests/d3e_dix.tl and its canaries). The record-table calls they make are priced by `@cost` wrappers in the seam (`d3e_rt_*`); the r3 publishes are computed (r3's ring-full wait, `r3_slot_wait`, is an `@event`): the index probes at 300 (265 instructions a hit, 274 a miss, section 2), the rest marked est.; the xe mark and the hand-backs are computed (v3t_spin, the DST-only delay, is an `@event`) The range functions loop over n entries and stay unbounded until budgets can be linear in n. `d3e_owner` checks xe's owner handle and the record table's (a load each) instead of `d3_owner`'s getpid, so a fill or a hand-back makes no system call; the calls that take the table's or r3's token before they touch either check xe's handle alone (`d3e_owner_x`). A group without ACC has commitment zero (xe_state_iface.md "Kinds"), so the seam keeps no commitment map. A block's slices stream contiguously from its start (`d3_r3_range`; `xc_block` checks the start), and an undone range with more than 4,096 destroys stops (77) instead of rebuilding only part of them.

## 14. Verifier workers (W1 d3w, node/state_disk3_par.tl)

N processes forked from the validator L read the state at a block's parent P (a sealed block, possibly
several pending slots above the committed head) while L verifies the block: TL_PAR's per-block workers
(node/import.tl imp_px_start) and the persistent verify workers (node/vpx.tl). Each is section 12's
build child with a slot index: a forked reader (section 3.1) whose private overlay holds, as a base below
its journal, the writes of the path from the head to P. They return records to L (exec_par_run's), which
replays them into its own open block ([state_iface.md](state_iface.md) 8.2); they never write the table
(`V3Own`: 92) nor publish to r3 (`R3Prod`: 100). W8 owns the glue (import.tl, vpx.tl, behind
TL_D3_PAR=1); this is the store's side.

**The API** (disk3 builds; STATE_FILES=full links none of it, so the glue needs stubs there that answer 0):

| Where | Call | Semantics |
|---|---|---|
| L, at the store's open, before any worker forks | `d3w_reserve(n) -> u64` | Up to n (at most 32) v2 reader slots for workers, leaving 8 of `V2E_SLOTS` = 64 free (the build child, the mempool process, r3's workers and the stager hold or reserve theirs), pinning nothing; maps the shared hand table (132 KiB) and export ring (128 MiB, NORESERVE) and the reader's private overlay (untouched). Returns the count (0: none, import alone). Once. |
| L | `d3w_ok() -> u64` | 1 in the disk3 validator that reserved workers. The glue's veto checks become `if_par_veto == 1 && d3w_ok() == 0` (d3_begin sets if_par_veto every block; every other fork still halts at its first state read, 92). |
| L, standing at P, before the fork | `d3w_hand(P_d32) -> D3wHand` | P's digest (0 or the head's: the committed head). A block open on P, empty or not, or none: its writes go into the export too. A descriptor in the shared hand table: the stager's ring entries of the kept slots at the path's bottom (no copy) and the rest of the path exported into the shared export ring at its values at L's position. Pins nothing. 0: refused (no workers reserved, P not where L stands, a path over 64 slots, an export over 64 MiB): import alone. `sealed D3wHand`: only this file makes one. |
| L, per worker | `d3w_arm(h, k) -> D3wArmed` / `d3w_arm0(k)` | Worker k (0..reserved) armed for hand h (`d3w_arm0`: a persistent worker, no hand): its slot pinned at the store's newest view (the index the child inherits) until the child takes its own. 0: refused (k armed or parked, h not live, no slot). |
| worker, right after its fork | `d3w_claim(a, h) -> u64` / `d3w_claim0(a)` | The reader slot claimed (`d3r_start`, `v3t_rdhold_set`: its own children read nothing, 92); with h, the base applied and a block opened on it: the worker's `bk_state_*` run through the reader path into its private journal at once (state_begin_block is a no-op then; abort goes back to the base). Exits 81 (the base moved under its reads, or a commit left the hand's path), 83 (not armed, a malformed op), 84 (the base does not fit). `d3w_claim0`: no base, no v2 view pinned until its first `d3w_begin`. |
| L, after the fork | `d3w_park(a, pid)` / `d3w_unarm(a)` | Parked with its pid (the kill rule's), or the slot given back when the fork failed. |
| L, once the worker is gone | `d3w_reaped(k)` | Reaped: its slot unpinned and free for the next arm. `d3w_pid(k)` the parked pid. |
| persistent worker, per block | `d3w_hand_of(id) -> D3wHand`, `d3w_begin(h) -> D3wBlk`, `d3w_end(b) -> u64` | The id the glue posted (its mailbox) taken as a hand (0: not published, or no longer held). `d3w_begin` pins the newest view and applies h's base with the same checks, opening a block: 0 when the base moved, the hand left its path or the base does not fit (the worker drops its share; 83 still exits). `d3w_end` once the block's records are written: the overlay (journal and base) dropped and the v2 view unpinned; 1 when the hand held to the end, else 0: its records are void. Commits and cuts reach persistent workers only through the next hand's base and pin (no `ovl_mirror`). |
| L | `d3w_hand_ok(h) -> u64` | 0 once a commit left h's path (its parked workers were killed first): drop its workers' records. |

`d3w_stat(i)`: 0 hands, 1 refused, 2 slots handed as ring entries, 3 slots exported, 4 export ops, 5
bytes, 6 ns, 7 hands marked, 8 workers killed, 9 arms, 10 arms refused; in a worker 11 its last base's
ns, 12 ops, 13 ring bytes, 14 bases applied, 15 bases refused.

**Typestate.** `session D3wKid`: a worker's token (its index + 1) is made only by `d3w_arm` / `d3w_arm0`
and ends once in each process: the worker's claim, L's park or unarm; a parked one comes out
(`d3w_unpark`) only to be released (`d3w_release`, under `d3w_reaped`). Only those steps write
`d3w_tok` (122), a second claim of one token is 123 (bugrev/d3w_claim_twice), a claim of an unchecked
arm 127. `session D3wBlk`: a persistent worker's block is begun once and ended once (124 for a begin
never ended).

**The hand.** A descriptor (2 KiB, 64 of them in a ring) holds the hand's id, a mark word, its own cut
word, the ring segments (absolute position, bytes, ops of each kept slot's entry: section 11) and the
export (position, bytes, ops). L publishes the hands started before it writes a descriptor and the hands
published after, the export ring's write bound (the export's start + 64 MiB) before an export, and sets
the cut word to "none" before it reads the entries. A worker copies the descriptor, applies the ring
segments oldest first and then the export (node/state_disk3_kid.tl `d3c_ring_apply`, reading each op
through a 192-byte scratch: the rings' pages are shared), and only after its last read checks: the hands
started below its id + 64 and its descriptor's id and mark unchanged, no cut below the end of its
segments and the stager's write end within a ring of their start (`d3x_ring_ok`'s rule, with the hand's
own cut word: `D3X_CUTLO` is reset at each build child's arm, so N live hands each keep their own, lowered
by `d3w_cut` from `d3x_cut` before the head moves back), and the export's write bound within the export
ring of its start. Any failure is 81 (per-block worker) or a refused begin (persistent): what a moved
ring put in the overlay is the worker's own memory.

**The kill rule** generalizes `d3c_commit`: `d3_commit1(x)` calls `d3w_commit(x)` before it writes. Each
of the last 64 hands whose path's next slot is x (slot and digest as the hand recorded them) moves on;
any other is marked in its descriptor (published before the commit writes anything) and every worker
parked on it is killed (SIGKILL). An epoch a worker pins while the mark is clear is a prefix of its path,
whose writes the base shadows; a worker that reads the mark clear after its last read read nothing of the
commit that set it. Persistent workers are parked with no hand and are not killed: `d3w_end` reads the
mark. A path fully committed marks the hand at the next commit (conservative: its workers should be done
by then). xe's commits without overlay slots (section 13) do not pass `d3_commit1`: verifier workers and
xe's seam are not meant to run together.

**The base's size** (the reader's overlay, node/state_disk3_rd.tl). The overlay's records go up to 262,144
accounts and 1,048,576 slots (private, NORESERVE: touched only as far as used), and its index is sized
per base (`d3r_base_begin(nops)`: the smallest power of two at least twice the base's ops plus the
block's room, 32,768 accounts and 131,072 slots, between the old index's 131,072 / 524,288 cells and
524,288 / 2,097,152): the mempool process and a small base keep the old index (and its first-touch
faults), a base of whole blocks gets up to 4 and 16 MiB of cells. Past 229,376 base accounts or 917,504
base slots the base does not fit (84). This applies to the build child's base too (section 12: it had at
most half of the old overlay).

**has_storage** (EIP-7610): a worker that cannot answer exactly (slots its base or its journal zeroed
with stored storage left, or an unknown stored root) exits 82, as the build child does (`d3c_inexact`).
The glue runs that transaction on L (or the block in-process), and respawns a persistent worker that
exited so.

**What L's replay needs.** Worker reads never insert, so they do not warm the table: L's replay check
(node/handler_par_tail.tl `exec_par_trust`, each record's reads against L's own state) probes every key a
worker read, and misses there are store reads on L's thread. The block-begin prefetch
(node/state_disk3_pftx.tl `d3pf_block`, TL_V3_PF) must keep reading the block's keys ahead on L.

**Tests** (tests/node/state_disk3/run.sh `par_runs`, PAR_ONLY=1; src-tl/tests/d3w_front.tl through
d3c_front.tl's `d_kid`): on random-phase blocks 1-3 pending slots above the head, N = 2-4 workers read
every key the workload can touch (their share and every 7th) and compare each with L's value at that
position. TL_D3W_T=1: L waits, and worker 0 executes the block and its write set is loaded (64 of 64
hands in seed 1 at 300 steps, every G, E, R and C line alike with full mode); 2: watchers read in three
rounds (each re-pins) while L goes on (path commits, evictions, drops; kills by a commit off the path),
half the hands carrying writes of the open block (written under a checkpoint, exported, reverted after the
forks); 3: three persistent workers forked once, a hand per job, L waiting half the time. Each with v2's
roots, the stager at 1 worker and at 2 with a 1 MiB budget. Canaries: no base (TL_D3W_CAN=1) and the
base's wipes dropped (2) read bad (seed 1, mode 1: 155 and 24 of 185 workers), the ring moved (3: L
publishes a cut to 0 in the hand's word) stops workers with ring entries (81) or refuses their begin, a
table write (4) stops with 92 and r3's stream (5) with 100; bugrev/d3w_claim_twice (123).

## 15. Forked readers at the owner's speed (W1, TL_D3_KFOLD, TL_D3_KPF, TL_D3_SHADOW)

A forked child that executes a block (the build child of section 12, the streamed verify's child, a verifier
worker of section 14) reads as a forked reader (section 3.1), so three things the validator has it did not:
its misses never warmed the table (each child read the same cold keys again, and what it read was lost when it
exited), its block began with no read ahead, and adopting its write set (`ovl_load`) read every written key
from the store again before r3 rooted it. Three changes, all in the store's files:

- **The fill log and the fold** (node/state_disk3_kid.tl, TL_D3_KFOLD, default 1). Every committed value the armed
  child reads from outside the table (the store, admission's side table, its block-begin batch) is appended to a
  shared log (16 MiB NORESERVE, mapped at the store's open; header written by the validator at the arm, records and
  their end by the child, the end raised after the record's bytes and nothing appended once the child dumped its write
  set, since the validator may arm the next child before it exits), and the validator folds it into the table as fills
  (`d3c_fold`: records wholly below the end it read; keys it does not hold; a slot whose account it does not hold is
  skipped): while it waits for the child, and at `ovl_load` before the
  write set, so adoption reads none of the child's keys from the store (the write-only load: a written key the
  child read is resident before its write applies). Why a folded value is the committed value now: the child reads
  the committed state only for keys its base does not hold, and while armed nothing but the path's slots commits
  (each of whose keys the base holds), so the key had that value at every epoch from the child's pin to the fold.
  After the child is reaped the validator keeps checking commits against the path until the next arm
  (`d3c_flive`) and folds nothing once one left it (`d3c_taint`, which also refuses the write set). Counters
  `d3c_fstat`.
- **The child's block-begin read ahead** (node/state_disk3_pfb.tl `d3pf_rd_txs`, TL_D3_KPF, default 1). At its
  block's begin a forked child derives the block's keys as the validator's prefetch does (the nonce ring and seen
  keys aside), drops the ones its overlay (base or block) answers or the table holds at its pinned epoch, reads the
  rest in one store/v3_pf.tl batch at its own view (its own io_uring ring, pages kept out of v2's page cache, which
  is the validator's, copied on write here) and puts the answers into its epoch's cache under admission's batch
  rule (`d3r_batch_fill`), each logged for the fold.
- **Admission's side table at a child's miss** (node/state_disk3_rd.tl `d3r_side_a` / `d3r_side_s`, only when the
  side table is up: TL_V3_PF). The entry is the store's value as of every layer whose keys were noted when it was
  read (store/v3_pf.tl's rule); that is the committed value at the child's pinned epoch ev once every commit the key
  can have changed at was noted: no stager (the validator notes a block's keys before its commit moves the epoch),
  the stager's done epoch (read before the entry) at least ev, or with a lagging view the probe's miss rule
  (eviction's sequence unchanged since the probe, so the key last changed at or before `v3t_rd_lag_need`, at most
  done). TL_D3R_CCHK=1 checks every such answer against the store.

**The measurement** (node/state_disk3_sh.tl, TL_D3_SHADOW=k, off by default; linked only in a build with D3_SHADOW=1, since its per-block fork has no bound in the validator's process tree, and node/state_disk3_sh_none.tl's no-ops otherwise). Every k-th block of at least 64
transactions that node/import.tl runs, right after the validator opened it, the validator arms the build child on the
block's parent, forks and waits (folding the child's log as it grows); the child claims, opens its reader's block
and returns into the same block's execution (the build's deadline cut off on that block, in the child and the
validator), and at its first root, seal or deferral writes its time and reader counters into a shared page and exits.
Then the validator executes the block itself. Lines (stdout): `state_disk3: sh C blk tx us claim_us faults reads
misses cache_hits side read_ahead logged status fork_us base_us base_ops ring_bytes path_slots ring_slots run_ns
claimed_ns open_ns waits lag` (the child), `sh A blk tx us faults fills store_reads` (the validator on the same block
after it, with the fold) and `sh L ...` (the validator on a block with no child). The child runs alone, on the table
the validator had at the block's begin. Faults are 0 in the shipped build (counting them takes a getrusage(2) call,
one more trusted function); the runs below counted them with one.

**Bench box** (m4-metal-large FRA2, EPYC 9254, performance governor, max 4.15 GHz; bloat10gf, MEM_CAP=24G, COLD=1,
TXGEN_PIPES=4, CPUS=0-7, 60 s cold phase; TL_D3_SHADOW=2, so half the blocks run twice and tx/s is not comparable).
us per transaction, whole-run sums over the blocks (C: the child, L: the validator alone, A: the validator after the
child's fold), N=3 runs each:

| run | child C | validator L | validator after the fold A | child misses/tx | child faults/tx |
|---|---|---|---|---|---|
| WORKLOAD=cold, TL_D3_KPF=0 TL_D3_KFOLD=0 (before) | 135.1 / 134.8 / 133.9 | 81.0 / 81.3 / 80.8 | 36.2 / 36.0 / 35.8 | 2.04 | 11.9 |
| WORKLOAD=cold, read ahead and fold on (after) | 81.9 / 82.2 / 82.4 | 78.8 / 79.5 / 79.5 | 17.9 / 18.1 / 18.0 | 0.001 | 11.1 |
| WORKLOAD=cold, after, shmem THP (`shmem_enabled=advise`), N=1 | 55.2 | 78.3 | 17.2 | 0.001 | 5.3 |
| hot (tip20, the default), after, N=3 | 39.1 / 39.7 / 38.8 | 18.2 / 18.1 / 18.3 | 13.8 / 14.0 / 13.8 | 0.000 | 4.3 |
| hot, after, shmem THP, N=1 | 25.3 | 17.2 | 13.0 | 0.011 | 1.4 |

So on the cold-heavy load the child's cold reads were the gap (2.04 store reads a transaction, each alone, against
the validator's 1.0): with its block read ahead in one batch it runs at the validator's speed (1.67x -> 1.04x; with
shmem THP 0.70x), and the fold halves the validator's own pass over the same block (36 -> 18 us/tx: the adoption's
reads are resident). On the hot load the table holds every key (0 misses) and what is left is the child's first touch
of shared pages: the record table is MAP_SHARED anonymous memory, whose page tables fork(2) does not copy, so a child
takes a fault (fault-around of 16 pages, ~3.8 us on this box) at its first read of every index and entry page.
store/v3_rt.tl asks MADV_HUGEPAGE for the table, which the kernel honours for shared memory only when
/sys/kernel/mm/transparent_hugepage/shmem_enabled is advise (never on the box): then a fault maps 2 MiB, and the hot
child goes 39 -> 25 us/tx. A C microbench on the box (8 GiB shared mapping, 400k random reads in a child right after
fork): 1,191 ns a read (124,813 faults) default, 35 ns with shmem THP (4,096 faults), 635 ns with fault_around_bytes
at 2 MiB, 19 ns after a MADV_POPULATE_READ of the whole region, which itself took 768 ms. The default load is
unchanged (my bundle against main's 441d577d, hot, cold phase, N=3 interleaved: 24,485 / 24,265 / 24,254 -> 23,765 /
24,130 / 24,084 tx/s, medians 24,265 -> 24,084, -0.7%, inside the runs' spread) and shmem THP alone lifts it
(24,941 / 25,012, N=2, +3.6% on the median).

**The child's claim** is the next cost: from before the fork to its block open, 95-130 ms a block on the cold load and
60-560 ms on the hot one (growing with the run), of which the fork is 13.5-14 ms on the validator's thread, the
child's base 0-1.4 ms (one path slot, a ring entry) and its block's open 10 us: the rest is `d3c_claim`'s
`d3r_start` -> `sd2r_start` -> `v2e_advance`, which loads the page index of the store's newest generation
(`v2_rd_load`) whenever it is not the one the validator's own (lagging) view had loaded, so every child reloads the
index. A child taking the generation the validator holds (its index inherited by the fork), or children that live
across blocks (section 14's persistent workers: their page tables, index and epoch cache stay), remove it.

**W7's additions**: the streamed verify's child (node/vt_sx.tl, a D3cKid of kind 2; W7's, not on main yet, so until it
lands nothing calls `d3pf_rd_grow`) reads ahead each batch of transactions its parts place (`d3pf_rd_grow`, from node/import.tl
`imp_sx_grow` through the glue, `d3pf_rd_txs` over a range: its block opens with none, so the block-begin read ahead finds
nothing); a child logs every seen-set answer it
takes (node/state_disk3_rds.tl, a committed value at its pinned epoch like a store read) for the fold, since the seen
slot of each expiring nonce is the one key per transaction the table never holds; and the validator folds a running
child's log at idle (`d3_idle`, 4,096 records a call). **AWS** (4 validators, bloat10g, tip20 with 1,000 accounts,
`--max-pending 0`; streamed verify arms on this branch, an `sxd=` diagnostic on each adopted block's vx line; runs
46293255636 / 46293272058 for an equivalent prior-value write set, 46295394610 / 46295410494 for this one, both
orders): the adoption (`ovl_load` and the root on the validator's thread) took 132-182 ms a block of 11-15k
transactions, of which `ovl_load` 112-169 ms, one store read per transaction (the new seen slot) and the root only
9-17 ms; with the fold of the seen answers 45-65 ms (`ovl_load` 31-47, no store read). The child itself: 22-27 us/tx
of CPU against the validator's 9.5-10.9 us/tx on the blocks it executed, with 0.07-0.23 store reads a transaction
(the hot load's keys are resident) and 2.5-3.0 minor faults a transaction (1.5-1.8 with shmem THP); its claim and
dump 45-300 ms of CPU a block; it finishes 94-403 ms after the stream's final part. tx/s: noise for the fold (-0.4%,
+1.5%: few blocks adopt, and the validator waits on the child first), +6.4% / +7.1% for shmem THP set by the harness
(46295426048 / 46295442945: the harness's setup steps run as root and can write
`/sys/kernel/mm/transparent_hugepage/shmem_enabled`).

What is left: the claim above; r3 fed during the child's execution (the child streams its writes into a ring the
validator applies to its open block on P while the child runs, so the close roots only the tail, as TL_XE=3 streams
its hot segment: ba4fcf3a); a fill log per verifier worker (section 14's workers log nothing yet: the region is the
build child's); shmem THP on the hosts (`shmem_enabled=advise`).


## 16. Found-slot handles and read records (W1, store/v3_rt.tl v3t_h*, TL_D3R_RREC)

A block's write-back (exec/tempo.tl tp_bat_flush: every account, then every slot the block changed, once, at the
block's end) found every key again that its reads had just found. In the validator exec already hands back the
table entry its read found (node/iface.tl if_shint, kept per exec entry for one block); a forked child (the build
child, the streamed verify's child) had no such thing, so its d3r_sstore probed the overlay twice, read the account
twice (exists, then st_touch) and read the committed value again through the table, the epoch's cache or the store,
all cold at the block's end (W7's AWS split: +3.4 us/tx for the child's write-back).

**The handle** (store/v3_rt.tl; the API W5's serial write-back shares): a u64 of 40 bits, what exec keeps per
slot entry (TP_SH_IDX): bits 0-27 the location, 28-37 a stamp, 38-39 the kind; 0 is no handle.

| Call | Semantics |
|---|---|
| `v3t_hs(e) -> u64`, `v3t_ha(e) -> u64` | A handle of slot entry e (account entry e) the caller found (a probe or a fill), stamped with the table's stamp now: eviction's pass count (header word 64, v3t_hpass) halved, its low 10 bits. 0 while a pass runs (the count odd). @insns 66. |
| `v3t_hs_at(h) -> u64`, `v3t_ha_at(h) -> u64` | The entry h names when it is of that kind and no eviction pass ran since it was made, else 0 (find the key again). Only an eviction pass frees an entry (which a later fill gives another key), and each pass moves the count by 2, so the entry still holds the key it held then. A fill's cuckoo move and the overflow's backward shift move index cells (the move sequence, word 16), never an entry: a handle holds across them. No key compare, no probe: one load of the header. @insns 79. |
| `v3t_hs_key(h, addr, slot) -> u64` | v3t_hs_at and the entry a live one of (addr, slot) (v3t_shint_ok): for a caller that did not keep the key beside the handle, or keeps a handle across more than 1,024 passes (the stamp's bits). The validator's d3_slot_hinted uses it. |
| `v3t_hmake(kind, loc, stamp)`, `v3t_hok(h, kind, stamp)`, `v3t_hent(h)`, `v3t_hstamp()` | The packing for a caller's own records (V3T_HK_R, stamped with the caller's generation): make, check, the location; the table's stamp (V3T_NONE during a pass). @insns 28 / 27 / 12 / 47. |

Rules: a handle is only where to look, never a value; the owner never evicts inside a block (v3t_evict), so a
handle made and used in one block of the owner always holds; a forked reader never writes the table, so its
handles name only its own records (below). No node code computes a table location: it keeps what v3t_hs made.
For W5 (d3s_sput in the validator, r3's stream batched per transaction): take the entry from v3t_hs_at(h) and write
there (v3t_sput), else d3_slot; the stream record needs the entry's cached hashed key, which v3t_shs(e) reads.

**Read records** (node/state_disk3_rd.tl, a claimed child inside its block; TL_D3R_RREC=0 off). A read of a key the
child's overlay does not hold makes its record there, unwritten, holding the committed value it read (written word
bit 2; an account's stored-storage mark in bits 8-15), and a slot read leaves that record's handle (V3T_HK_R,
stamped with the overlay's generation d3r_hg, one more whenever block records are dropped) in if_shint. exec keeps
it and hands it back at the write-back, so d3r_sstore writes that record with no probe and no committed read: the
handle is taken when its record is a live record of the same key (its index at most d3r_sn, the key compared),
else the key is found as before. d3r_sstore reads the account once (exists and st_touch) and d3r_set_account
writes the record d3r_aget found or made. A cached committed value holds for the child's block: the child reads
committed values only of keys its base does not hold, and while it is armed nothing but its path's slots commits
(each of whose keys the base holds), so such a key has one committed value at every epoch the child can pin
(section 12, Soundness). Reads make records only while the block's room for writes is left past them (D3R_ARES
accounts, D3R_SRES slots), so a block that fit before still fits. ovl_dump writes only records with bit 1, the
journal saves and restores the written word with the value (a revert of a write to a read record leaves the read
record), and has_storage reads only records with bit 0.

**Tests.** tests/store/v3_rt.sh: every slot check keeps a handle of the entry it read; after every step each one
v3t_hs_at still takes must name the entry a probe finds (kind 33), and after every eviction pass v3t_hs_at must
refuse each one made before it (34); the long run of tiny indexes must meet handles whose entry the pass evicted
and that it left alone (seed 102 at 60,000 steps: 128,101 made, 7,510 / 2,569), and the runs limited to 6 lanes a
bucket a handle taken after a fill's cuckoo move moved its index cell (moved_taken: moves free no entry, so a
handle holds across them); canary 17 (v3t_hok ignores the stamp) is caught by 33 at every seed tried. The reader's side
runs in tests/node/state_disk3/run.sh's kid runs (every child build alike with full mode).

**Smoke** (this Hand, shared, load 8-20: ratios only; src-tl/tests/d3c_xb.tl with TL_D3C_XBW=1, the bench's
batched write-back: 4,000 transactions a block, each reading a sender's account and four balances, the block's end
writing each account and each slot once with the handle its read left, in a scattered order; 1,000 senders, fresh
recipients; two sets of 3 interleaved runs x 4 rounds, medians of 12): the child's write-back 12.45 / 10.97 ms ->
3.42 / 3.10 ms a block (3.1 / 2.7 -> 0.85 / 0.77 us/tx), its committed reads 20,002 -> 4,002 a block (the fresh
recipients' first reads), handles taken 6,001 and refused 0 a block; the child's block 26.4 / 26.7 -> 21.7 / 21.4
us/tx against the owner's 21.8 / 21.2 -> 20.2 / 20.3 (child over owner 1.21 / 1.26 -> 1.07 / 1.05).

