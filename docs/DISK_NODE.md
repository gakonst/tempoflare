# The disk node, redesigned from the hardware up

(Nov 28 2026: datadir v1 (Store Format 2: store/kv.tl, trie_db.tl, eng.tl, eng_layers.tl, filedisk.tl, warm.tl), the STATE_FILES=disk node over it (node/state_disk.tl, node/store_load.tl) and their drivers and tests were deleted; datadir v2 (STATE_FILES=disk2) and disk3 replaced them. What this document says about them is history.)

This is the design of tempolang's second disk-backed node: a new store
(datadir v2) and a new node path (`STATE_FILES=disk2`, retired: the datadir
v2 node is `STATE_FILES=disk3` now, docs/engine/disk3.md, over this store). The goal is to beat
Rust tempo on real state, not to tune the v1 store. Where it and
docs/STORAGE.md disagree, this document wins; STORAGE.md stays the record of
v1. Every measured number names its source. "(est.)" marks arithmetic.

## 0. Targets

Against Rust tempo `tempo/v1.19.0` (697ea978, which pins reth rev 31d05e14),
on the docs/REAL_STATE.md method: dev-georgios, `CPUS=0-7`, `MEM_CAP=24G`,
`COLD=1`, txgen `tip20` at 50,000 tx/s offered, 90 s cold then warm, N≥3
interleaved.

| Metric | Rust tempo | tempolang v1 disk (main 21725555) | Target |
|---|---|---|---|
| Cold tx/s, bloat10gf | 34,663 | 1,532 | **≥ 41,600** (1.2x) |
| Warm tx/s, bloat10gf | 33,405 | 1,865 | **≥ 40,100** (1.2x) |
| Import, bloat10g(f) | 529 s | 864 s | **≤ 529 s**; aim ≤ 180 s |
| Datadir, bloat10g(f) | 27.7 GB | 33.9 GB | **≤ 27.7 GB**; aim ≤ 10 GB |
| Cold device read per tx | 0.47 KB | 18.5 KB | ≤ 0.5 KB |
| 100 GiB (1.64B slots) | ~250 GB datadir (est.) | not run | the same four ratios |
| In-memory node (docs/PERF.md) | | ~31.6k landed tx/s | **no regression** |

The budget that follows: at 41.6k tx/s the serial chain (the work no other core
can take) gets at most **24 µs per transaction**, and steady-state reads at
most ~0.5 KB per transaction (about one 4 KiB page per eight transfers, ~20
MB/s). Today the disk node's validator thread spends ~640 µs per included
transfer (REAL_STATE.md, "Ceiling"): 27x over budget.

## 1. Where the 640 µs go, and what removes each piece

The main-thread profile (bloat10gf, perf, 60 s of cold; REAL_STATE.md
"Ceiling"), in µs per included transfer, against this design. "After" is the
serial cost left on the validator thread.

| Share | µs/tx now | What it is | Design piece | Serial µs/tx after (est.) |
|---|---|---|---|---|
| 31% | 198 | root: td_region trie walk 22.5, of it kv trie-node lookups 10.4 and seeks 6.4 | §2.4 no stored nodes below bucket depth, §4 resident top, root workers, root-ahead | 2 |
| 11.5% | 74 | execution, reads through eng → kv → pread | §3 cross-block cache, prewarm, batched reads | 15-20 (§6.3) |
| 16.7% | 107 | kv_commit: apply 7.3, checkpoint pages 5.7 | §7 logical WAL, forked merger | 1 |
| 5.5% | 35 | second root of a block built before its parent finalized | §4.1 one root per block | 0 |
| 15% | 96 | admission: pl_exec of every arriving tx | §6.2 admission process on a reader epoch | 1 |
| 13% | 83 | selection, seal, RPC glue | §6 pipeline | 3 |
| off-CPU | | cold page waits (18.5 KB/tx) | §2 preimages under the owner, §3 prewarm | 0 on the serial path |
| | **~640** | | | **~22-27** |

The last row is the honest part. Storage alone takes the disk node from ~1.5k
tx/s to about the in-memory node's rate: that node builds at 36 µs per
transaction (root 9) and did 16.9k on bloat1gf against Rust's 30.7k
(REAL_STATE.md "Ceiling"). 1.2x Rust also needs the shared build path at
≤ 20 µs/tx (§6.3). That is shared code which moves the in-memory node, so it
lands only with a box A/B that shows no regression.

## 2. On-disk layout (datadir v2)

### 2.1 Principles

- **One read per cold key.** A lookup is a binary search of a RAM page index,
  then one 4 KiB page read. No B+tree descent, and no one tree for all data.
- **Co-location by owner.** An account's slots, sorted by `keccak(slot)`,
  and their preimages when kept, sit on the account's own pages. A block's new
  slots for one account (the expiring-nonce ring: 2-3 per transfer) land on
  that account's few hot pages. In v1 they land on a random leaf among ~170M
  Preimages entries (table 7, keyed by `keccak(slot)` alone), which is why v1
  reads 18.5 KB per cold transfer. reth's HashedStorages is dupsort under
  `keccak(addr)` for the same reason.
- **Store no trie node that can be recomputed from a page already read.**
  reth stores every branch. mojempo exp-disk5 stores none below a per-owner
  bucket depth, and measured device reads per tx 9.8 → 1.4 and build root -68%
  at 100 GiB.
- **Bytes are encoding.** v1's 33.9 GB is a 32 B owner in every entry (5.6 GB),
  unstripped values (5.0), entry headers (4.2), duplicated node hashes (2.0)
  and one byte per nibble in keys.

### 2.2 Files

The datadir is `state.v2`, one file grown with fallocate in 1 GiB steps, and
`wal.v2`, an append-only ring of logical block records (§5). A state file with
another name (tests keep several in one directory) gets its own WAL,
`<name>.wal`, never the directory's `wal.v2`. The WAL's last page holds a
header naming the WAL id the superblock names; an open whose WAL file names
another datadir's id is refused (`v2w_open` 16) instead of replaying or
missing its records, and a WAL made before the header keeps its ring's layout
with the header in a page added after it. `state.v2` holds:

- a **double superblock** (2 × 4 KiB): format version 2, the last applied block
  and its state root, the page index's extents and checksum, the top table's
  extents, the WAL position it covers, and opaque meta (256 B);
- **pages**, 4 KiB, of four kinds: FA (accounts), FS (slots), CODE, and TT (top
  table). 16 KiB pages are a format constant to measure.

### 2.3 Page format (from PR #763, src-tl/store/pages.tl)

Every page has a 48 B header (kind, flags, count, the owner for FS, gen,
checksum, first key), entries packed from the front and a u16 directory from
the back. The page index also holds the page's checksum, so a lost, stale or
misdirected write is caught.

- **FS (slots).** Sorted by `(owner = keccak(addr), hslot = keccak(slot))`,
  with the owner stored once per page. An entry is `shared-prefix u8 | hslot
  suffix | vlen u8 | value with leading zeros stripped`, plus its 2 B directory
  slot. A bloat slot (a 3 B value) costs ~36 B; #763 measured **41.2 B/slot for
  FS+FA** on bloat1g. **Strict fences:** no 8-byte key prefix straddles two
  pages, so one page always answers a lookup.
- **Slot preimages, optional.** With `--preimages` the raw slot (32 B,
  zero-stripped) follows the value in the same entry, so the put lands on the
  page the write already dirtied. Rust keeps none (hashed state only), and only
  `db state --format json` needs them, so they are **off by default**.
- **FA (accounts).** Sorted by `keccak(addr)`: a varint nonce, the stripped
  balance, a flags byte, then the code hash, storage root and TIP-1108
  commitment when present, and the 20 B address preimage, always. An EOA is
  ~43 B (est.).
- **CODE.** By code hash, chunked.

### 2.4 The trie: a resident top table and buckets

- Each trie (the account trie, and one per owner) has a **bucket depth** D: the
  shallowest nibble depth at which every subtree has ≤ 512 leaves (mojempo's
  `BK_BUCKET_TARGET`). A small trie is one bucket (D = 0).
- A **bucket** is the run of FS (or FA) entries under one D-nibble prefix: a few
  consecutive pages, with page starts aligned to bucket starts. Its first page's
  header holds the bucket's top branch (a state mask and 16 × 32 B child
  hashes). The nodes below it are not stored: a dirty bucket's subtrie is
  rebuilt from its leaves, on pages the value reads already loaded.
- Nodes **above** D live in the **top table**: `state_mask u16 | packed ext
  nibbles | 32 B per branch child`, with no own hash (it is in the parent, and
  the root is in the superblock). It is read into RAM at open with one
  sequential read and stays resident: ~0.2 GB at 10 GiB, ~2 GB at 100 GiB
  (est.).
- A bucket past 2,048 leaves (adversarial growth) splits 16 ways and D grows
  for that subtree; the top table records each subtree's depth.

Expected size at bloat10g (163.8M slots): FS+FA 41.2 B, bucket headers ~2 B,
index 0.2 B: **~44 B/slot, ~7.5 GB** (est.) against Rust's 27.7 GB, and
~13 GB with preimages. At 100 GiB, ~75 GB against ~250 GB (est.).

### 2.5 Page index

A sorted array with one 16 B entry per page, `(first key prefix 8 B, page id
u32, checksum u32)`: ~2M entries (32 MB) at 10 GiB, ~25M (0.4 GB) at 100 GiB.
It is loaded at open; a lookup is a binary search, then one page read. Open is
O(index + top table): ≤ 1 s at 10 GiB, ≤ 5 s at 100 GiB.

## 3. The read path

The reads that reach the disk are first touches; a cache of committed trie
nodes gave no cold win (REAL_STATE.md, "A write-through cache of trie nodes").
So the read path moves first touches off the serial thread and batches them.

### 3.1 Cross-block state cache

A record cache keyed by `addr` and `(addr, slot)`, absent values included, in
the validator process. It is refreshed with every block's post-state and shared
by build and verification. It is state.tl's slab cache with eviction added and
a budget inside MEM_CAP (default 4 GiB, Rust's cross-block cache size). On
txgen's load the hot set (1,000 senders, 4 tokens, the nonce ring: ~6k slots
and ~1k accounts) is resident after the first block, which is why Rust reads
0.47 KB per tx.

What landed (node/state_disk2_ev.tl): a budget, not yet an eviction order.
Past TL_V2_CACHE_MIB of records (default 4096: accounts, slots, codes and
their bytes) or three quarters of a table's configured records, the node
empties the tables at the next commit with nothing above the store's
committed state (no block open, no overlay, no kept layer, nothing listed,
an empty journal; store/state.tl's st_commit_one and node/state_full.tl's
ovl_commit end with ST_BK_IDLE), so no read changes; the table pages are
dropped (MADV_DONTNEED) and the hot set is read again on its next misses.
The split mempool process does the same after it moves its view to the
node's newest (its tables then add nothing to the store either). Without
such a commit the slabs fill as before (exit 95). An LRU over the slab
(keeping the hot set across an eviction) needs record moves that every
holder of a record pointer follows, and is next.

As built (2026-11-24): the cache is state.tl's tables, with no eviction,
in the validator and again in the TL_SPLITVAL mempool process. Their slot
hash table is sized by tl-datadir's L line, capped at `TL_V2_SLOTS`
(67,108,864 slots: a 1 GiB table per process), not by the store, which made
it 32 GiB per process at 100 GiB (REAL_STATE.md, "disk2 memory"). Until
eviction lands, the cap is also the records a run may load before the
node halts (exit 95). The memory budget at 100 GiB, measured: the two
tables 2.1 GB, delta layers 1.3 GB (budget 2 GiB), the page index's chunk
images 1.0 GB and the bucket summaries 0.74 GB over their copies (the only
parts that grow with the state), records 0.64 GB, the RPC block store 0.59
GB, a load cgroup peak of 16.2 GB under the 24 GiB cap.

### 3.2 Prewarm

While block N executes, P prewarm processes (default 4) execute the selected
transactions 16 ahead on a read-only view and record the keys they touch; the
executor then issues one batched read for the misses. A prewarm process needs a
consistent view (§6.1). Until reader epochs exist, it may still issue `pread`
or `fadvise(WILLNEED)` hints: the kernel page cache is shared, and a hint is
never trusted.

### 3.3 Batched I/O: io_uring

- A new `store/uring.tl`: `io_uring_setup` and `io_uring_enter` (425, 426)
  through `syscall6`, the SQ and CQ rings and SQEs mmapped from the ring fd, and
  the SQ tail published with a plain store after the SQE stores (x86 TSO). One
  ring per process (`SINGLE_ISSUER | DEFER_TASKRUN`), 256 entries, QD 64-256,
  buffered reads. Each raw syscall site is `@trusted` with a row in
  ARCHITECTURE.md's table.
- A pread fallback when setup returns -EPERM or -ENOSYS, and the same
  `get_batch(keys) -> pages` API in simdisk.tl, so the crash DSTs cover it.
- mojempo exp-uring measured 413-520k IOPS per process at QD 64 against 13-15k
  with pread, and buffered reads as fast as O_DIRECT. Single reads stay plain
  `pread`. Streams (merge, import, WAL) use O_DIRECT, or `DONTNEED` after sync,
  so they don't evict the pages lookups need.

What landed (store/uring.tl, tests/store/uring.sh in `GROUP=store`):

- `ur_get_batch(fd, offs, bufs, n)`: 4 KiB at `offs[i]` into `bufs[i]` for
  every i < n, in windows of 256 with up to `ur_qd` (default 64, 1-256) in
  flight; returns how many items came back short (end of file, or an error
  pread also hit), their tails zeroed. Batches below `ur_min_batch` (2) use
  pread.
- Setup tries `SINGLE_ISSUER | DEFER_TASKRUN | SUBMIT_ALL | NO_SQARRAY`, then
  without NO_SQARRAY (-EINVAL before 6.6). DEFER_TASKRUN is required, not
  optional: with it the kernel writes CQEs and reads the SQ tail only inside
  this process's `io_uring_enter`, which is what makes plain 8-byte stores of
  the u32 ring words safe without atomics. The ring is per process (pid
  checked per batch), so a forked prewarm or root worker sets up its own.
- Fallback to pread for every batch on any setup error (-EPERM, -ENOSYS,
  -EINVAL), a ring layout it does not expect, `TL_URING=0` or
  `ur_force_off()`; per item on a completion error other than EAGAIN or
  EINTR, or more than 16 of those. Short completions are resubmitted for the
  rest of the page. An error from `io_uring_enter` itself other than EINTR,
  EAGAIN or EBUSY halts (77), as filedisk's pread failure does.
- The device API: `sd_get_batch(offs, bufs, n)` in simdisk.tl (each item one
  sd_read, so a batch sees exactly what the crash DSTs model) and, for
  filedisk.tl, in store/filedisk_batch.tl (the ring on filedisk's fd; item by
  item under O_DIRECT). simdisk.tl's is `@total` over one `@trusted`
  sd_read per item. Both link only where named: `STATE_FILES=disk` lists
  them, the full builds do not.
- Checked: the ring logic is checked tl0; the raw sites are 12 `@trusted`
  leaves (setup, enter, the two mmaps, the u32 ring loads and stores, the CQE
  reads, pread, the zero fill, the test scribble, the environment read).

Expected: cold device read per tx 18.5 KB → ≤ 1 KB from §2 alone (est.: the
random Preimages leaf and the trie-node pages are gone), with first-touch
latency off the serial thread from §3.2 and §3.3.

## 4. State roots: incremental and parallel

- **A sorted dirty set per block.** The block's writes, already in RAM, sorted
  by `(owner, hslot)`. A storage trie's dirty buckets are runs of that list.
- **Bucket rehash.** For each dirty bucket, whose pages are resident because
  its values were read to execute, rebuild its subtrie from the leaves, hashing
  level by level with `keccak256_many` (crypto/keccak.tl:267, the AVX-512 path
  that mpt_mem uses and trie_db does not).
- **Top table update** in RAM: the dirty paths above D, the storage root into
  the account's FA leaf, then the account trie the same way.
- **Parallel.** Storage roots are independent. R root workers (forked, default
  4) take owners partitioned statically by `keccak(addr)` nibble range (tl0 has
  no CAS, so no work stealing). The top table and bucket pages they read are
  shared memory (a memfd mapped `MAP_FIXED` over the arena range before fork,
  as `st_share_slab` does), and each worker writes only its own owners'
  hashes. The account trie runs after, on worker 0.
- **Root-ahead.** Each transaction's dirty keys stream to the root workers
  while the block executes (Rust's sparse-trie task, zempo's root_ahead), so the
  serial tail is only the last transactions plus the account trie.

Expected: the root's 31% (~198 µs/tx) → ~2 µs/tx serial, and ~5 µs/tx of
worker CPU (est., from the in-memory node's 9 µs at 36 µs/tx without the
trie_db walk).

### 4.1 One root per block

The built block's post-state, dirty list and root go straight to finalization
(Rust's InsertExecutedBlock): the proposer never re-executes or re-roots its
own block. A block built before its parent finalized keeps its rooted batch in
an unfinalized delta layer (§7), so the 22% of big blocks that root twice today
(5.5% of the thread) root once. As built: §9.4.

### 4.2 M3 as built: store/v2_root.tl

v2_root_pending (store/v2.tl) prepares the staged accounts, then calls
`v2r_roots`: every storage root, then the account trie. v2.tl's serial
loops (v2_trie_update, v2_owner_root) stay as the reference
(`v2r_use_ref(1)`; tests/store/v2_root.sh runs it beside the new path).

- **Delta layers (M2).** While finalized blocks wait in layers
  (store/v2_delta.tl), the parent merges each job's staged leaves over the
  layers' leaves of its key range (`v2r_overlay` over `v2l_leaves`; a
  delete stays a delete, so it removes the page leaf under it), and a job
  whose owner a layer wiped gets no page refs: the same leaves
  v2_read_leaves gives the serial path.
- **Jobs.** A root is a list of jobs: one per dirty bucket of a trie with
  D >= 1 (its summary), and one per owner rebuilt whole (D = 0, new, wiped:
  its root and leaf count), then the same for the account trie. A job is
  self-contained: the staged leaves of its key range (the sorted dirty set,
  as v2_slots_lr and v2_accts_lr make them) and the ids and checksums of
  the pages that hold its stored leaves, which the parent looks up in the
  RAM page index. Whoever runs a job reads those pages (checked against the
  checksums), merges and rebuilds.
- **Batched rehash.** A worker builds a chunk of jobs (up to 65,536 merged
  leaves) at once: every leaf node of the chunk is encoded straight into a
  message buffer and hashed in one keccak256_many call (the 8-way AVX-512
  path), then the branches level by level, deepest first, one call per
  level and one for the extensions above it. The bytes are v2_build's (a
  job past the chunk runs v2_build itself); the tests compare roots, not
  just summaries.
- **Workers.** R root workers (`TL_V2_ROOTW`, 1..16, default 8: on
  bloat10gf, N=3, R=8 beat R=4 in both phases with ranges apart, without
  root-ahead at 3dda87e6 (1,811 against 1,463 cold, 1,897 against 1,573
  warm tx/s) and with it at 42fb1cea (2,303 against 2,158 cold, 2,325
  against 2,199 warm); R=4 had beaten R=1 at 59c24b41; REAL_STATE.md "M3
  roots: more root workers" and "M3 roots: root-ahead"): worker 0 is the calling process, workers
  1..R-1 are forked once and wait on a SOCK_SEQPACKET socketpair (sent with
  MSG_NOSIGNAL, so a dead worker is an end of stream, never a SIGPIPE). Job
  j belongs to worker `(b * R) >> 8`, b the first byte of its key range:
  keccak(slot) of a bucket, keccak(addr) of an owner rebuilt whole. This is
  a static partition by key, not by owner as first written above, because
  a block's writes sit in a few owners (txgen's four tokens and the nonce
  ring): by owner, four workers would get one token each at best.
- **Shared memory.** The jobs, their leaves and page refs, and the results
  are MAP_SHARED regions mapped before the fork (the import's v2i_shm
  pattern), so pointers match in every process; the parent's index, level
  arrays and staging stay private, which is why a job carries its page refs
  instead of the workers reading a memfd over the arena. A worker reads
  pages with its own pread on the inherited datadir fd. No commit runs
  while a round is out (v2_root_pending returns after the collect), and a
  page a commit frees is reused only by a later commit.
- **The parent's tail.** Results are applied in job order (v2_lv_put, a
  fresh value slot for a LEAF). The summaries above the dirty buckets are
  then fixed level by level, deepest first, over every storage trie at
  once: a level's branches go into one keccak256_many call (v2_fix's
  payloads and summaries; v2_fix itself for a summary with fewer than two
  children), reading a parent's 16 children as one span. Then the storage
  roots go into the staged accounts, and the account trie's round follows
  the same way.
- **Failure.** A round sent is collected exactly once (session
  `V2rRound { -> V2rSent by v2r_send; V2rSent -> by v2r_collect; }`). A
  worker that does not answer (a corrupt page under failstop exits 94) is
  lost: the parent runs its share and meets the same page; the workers
  restart next round. A worker in soft mode reports v2_bad in its answer.
  A process forked from the one that started the workers (a speculative
  build) roots in-line over private copies of the regions; v2_close stops
  the workers (they hold the datadir's fd and flock). Over simdisk the
  workers are forked for each round (`v2r_config(R, 1)`), since one forked
  earlier would not see the device's new image.
- **Tests** (tests/store/v2_root.sh, `GROUP=store`): store/drivers/v2_dst.tl
  at R = 1..8 over simdisk (modes d, c, x; buckets 0/4/2; preimages on and
  off; a 3-leaf chunk at even R, so most jobs take v2_build's path), over a
  real file with workers forked once across commits and reopens, every
  staged root against store/mpt_mem.tl and every committed root against
  oracle/'s tl-trie (alloy-trie); a lost worker on both; the serial
  reference. store/drivers/v2_root_bench.tl times v2_root_pending per block
  over a real datadir, read-only, and prints each block's root, which must
  be the same at every R and on the reference.

Root-ahead is 4.3. Not yet: batched page reads in the workers' gather (store/uring.tl), a decode of
only a bucket's key range of a page, and a cache of hot buckets' leaves
across blocks.

### 4.3 Root-ahead (store/v2_root.tl)

While a block executes, the node (node/state_disk2.tl `sd2_ahead`, every
256 slot listings) notes every listed slot of a live account at its current
value (`v2r_ah_note`), and `v2r_ah_go` plans a job for every bucket of a
trie with buckets whose notes changed since its last plan: the notes as
staged leaves, over the delta layers' leaves of the range, with its page
refs, in a second set of shared regions. Workers 1..R-1 build these jobs
(op 2 on the worker socket) while the parent keeps executing; the parent
never builds an ahead job when workers run. The notes stay sorted: each
pass merges the new ones in.

At the root, a storage bucket reuses an ahead summary only when four things
hold: the base is the one the plan read (superblock generation, delta layer
count and bytes, overlay switch: the epoch; a pass that sees it move waits
for the outstanding rounds and drops every entry), the trie and bucket are
the same, the ahead job finished cleanly (its worker read every page it
named with the right checksum; a bad page marks the job instead of
stopping the worker), and the bucket's staged leaves at the root are byte
for byte the planned ones. A bucket's summary is a function of exactly
those inputs, so an ahead result is a hint: a mid-transaction value, a
revert, an abort, a reused state record or a parent block finalized in
between only costs a rebuild. A forked copy of the node (a speculative
build) neither plans nor reuses. Off with `TL_V2_AHEAD=0`, and without
workers. The account trie is rooted at the end, as before.

Tests (tests/store/v2_root.sh): v2_dst's argument 15 notes every put and
plans every 8 puts, in-line over simdisk (modes d, D, C at every R) and
over a file through the workers (d with every committed root against
tl-trie, K at 4 and 8 workers, a lost worker during ahead rounds); mode A
runs the dangerous orders on purpose (a plan over a base that moved, a
stale value, a plan that holds), and mutants that skip the value or the
epoch check fail it at every seed. Not yet: the account trie and owners
without buckets ahead, and the layers' lookups in planning (M2).

## 5. Durability

- **An acknowledged finalized block is durable**, as in v1. Finalization
  appends the block's logical record to `wal.v2` (block number, parent root,
  root, and the sorted dirty list as `(key, new value)`, ~40 B per write) and
  waits for its `fdatasync`, which runs on the syncer process (as built,
  store/v2_wal_file.tl: forked at the first finalization, one request and
  one status byte over two pipes) while the finalization applies the layer
  and starts a merge, and is waited for before `v2_finalize` returns (v1's
  KvLog shape took the log step from 28 to 2.6 ms). Rust is
  weaker: it acknowledges after batched persistence every ~25 blocks and relies
  on consensus to re-deliver what a crash lost.
- **Checkpoints are merges.** The merger (§7) writes new pages copy-on-write,
  fsyncs them, flips the superblock to the new index and top table, and moves
  the WAL's low-water mark. A page is reused only once the superblock that freed
  it is durable **and** no reader epoch older than that superblock is alive.
- **Recovery** reads the newest valid superblock, loads the index and top table,
  and replays the `wal.v2` records after its block, recomputing each root and
  checking it against the record. The replay is bounded: the merger runs every
  K = 32 blocks or 256 MiB of WAL. Recovery yields a prefix of the acknowledged
  blocks.
- **Damaged records.** Each record is written twice, at the same offset in
  the ring's two halves, and read from whichever copy passes its checksum.
  When neither does, recovery rebuilds the record from the two (each run of
  sectors where they differ taken from one copy or the other, at most 8 runs,
  against the record's checksum: store/v2_wal.tl `v2w_read_mend`), so damage
  to different sectors of the two copies loses nothing. A record that cannot
  be rebuilt ends the log only when nothing shows it was acknowledged: when
  the next record's header lies inside its extent (the next record's write,
  misdirected over it) or follows it, recovery reports the damage (v2w_open 4,
  `v2w_followed`) rather than drop an acknowledged block. What two copies
  cannot tell apart remains: the last acknowledged record damaged in the same
  sectors of both copies, with no trace of the next record, reads as a torn
  tail (v2_dst X: 3 of 2,001 seeds at bucket 2, against 25 before). The DST
  counts that case apart (the second number of detected=, e.g. 0/1) and does
  not fail on it: a crash with damage that lost exactly the last
  acknowledged block, where recovery ended at a record some copy's header
  names (store/v2_wal.tl v2w_tail_named). Any other loss fails.
- **Verified by** a crash DST over simdisk at every op class (torn, lost,
  reordered and misdirected writes, bit rot; kv_dst's canaries ported), a kill
  test on a real file, and a differential: the same random workload on v2,
  mpt_mem and the reference (the oracle) gives the same roots.

### 5.1 Crash points, enumerated

tests/store/v2_dst.sh loses power at random ops with random outcomes;
store/drivers/v2_dst.tl mode E (`src-tl/tests/crashmc.run`, `sh
tests/store/crashmc.sh`) does it at every op and, within bounds, with every
outcome, and checks each recovery against a model.

- **The workload** (fixed per seed): create, blocks finalized through the
  WAL with in-line merges every 2 blocks (an aborted block in five, meta every
  third), a clean close and reopen, two blocks left unmerged and then a drop
  and a WAL replay that merges them, a clean close. Twice: on the plain path
  (`v2_finalize`) and on disk3's given-root path (`v2_finalize_given` with
  the model's storage roots and bucket records, every merge's summaries
  exported, undone and imported as a forked merger's adoption takes them,
  `v2_given_settle` after the replay). With KINDS bit 8, a third run on
  disk3's own commit path (node/state_disk3.tl d3_keep and d3_commit1):
  each block rooted and kept (`v2_keep_root`) over the kept layer below,
  the bottom kept layer finalized (`v2_finalize_kept`, its WAL record
  written and synced) once the next block is kept over it, the top kept
  layer popped after a finalization at b % 4 == 1 (another fork's) and the
  block run again, a refused keep or b % 7 == 2 dropping every kept layer
  and finalizing the block from staging (`v2_finalize`), every kept layer
  finalized at b % 3 == 0 and before the clean close (only then do in-line
  merges run), and a drop with a kept layer held over a finalized,
  unmerged one, then a WAL replay that merges it; no meta and no codes.
- **Crash points**: before every disk op k = 1..K (each write and each fsync,
  numbered by simdisk) and after the last, simdisk (`sd_cm_emit`) sends what a
  power loss there leaves: the durable image and the writes pending since the
  last fsync, with the blocks it may recover to, lo (the last block whose
  finalize returned) to hi (the one in flight).
- **Outcomes**: each pending write lost, landed whole, or torn at a sector
  boundary (its first t sectors landed), applied in issue order, so of two
  writes to one sector the later one that landed wins (simdisk `sd_sel`, a
  deterministic selector beside the random fault model, which draws as
  before). Every combination when at most P writes are pending and the
  product of (sectors + 1) is at most OMAX (exhaustive); else a fixed set
  (sampled: all lost, all whole, issue-order prefixes, a prefix with the next
  write torn half way, each write lost alone and landed alone, seeded random
  ones).
- **Recovery** of each outcome runs in a fresh process: a server forked
  before any store code ran keeps the crash point's image and forks a child
  per outcome, which applies it and opens the store (`v2w_open`: v2.tl's
  superblock choice, WAL recovery and its merges). It must open (a crash
  inside create may also leave no datadir), report no damage, give a block B
  with lo <= B <= hi whose root, meta, accounts, slots (and their
  iteration) and codes are the model's of B, root a probe block staged over
  it as the model does, and (after the all-lost and all-whole outcomes, or
  every outcome at LEVEL 4) give B and the same reads again after a clean
  close and reopen. For the all-lost and all-whole outcomes, recovery itself
  also loses power at each of its first RJ ops (its pending writes all lost,
  all whole) and another fresh process recovers that.
- **The flip protocol**, checked at every crash point against the durable
  image (opened by v2.tl's `v2_open` in a child, which reports its
  generation and the pages it names): a superblock is written with the
  durable generation + 1 into the slot the durable one does not use, and no
  other page the durable superblock names is written before the flip.
- **Lanes**: crash points split by k mod LANES (one per online CPU by
  default), each lane replaying the workload with its own server, so every
  count is the same whatever LANES is.

The default run (`E 1 6 2 1 0 11 3 64 3 0 10 1 3`: 6 blocks, bucket 2, the
plain, given-root and kept paths, P <= 3, OMAX 64, 10 sampled outcomes, RJ 3) prints one line,
`meter: crashmc points X of K checked (exhaustive Y, sampled Z), outcomes O,
recoveries R, P<=3, T s`; src-tl/tests/crashmc.heavy runs 15 blocks at two
bucket sizes with P <= 4, OMAX 1024, 48 samples, RJ 64 and the reopen after
every outcome. tests/bugrev's crash_* cases put back b1dd9c68 (the meta
chain unset at open) and the crash-related canaries (a merge's flip before
the pages' fsync, an acknowledgment before the WAL's fdatasync, the
simulated syncer's answer without the sync, a merge that keeps the old WAL
low water), and on the kept path crash_kept_wal_layer (a kept
finalization's WAL record taken from the top kept layer) and
crash_kept_ack_nosync (the acknowledgment before the fdatasync); each is
rejected with its crash point and outcome. v2w_canary 7 (a kept
finalization keeps the segments above it too) is not: it leaves the
process's own summaries wrong, never the disk (tests/store/v2_dst.sh mode
U's reads catch it). Kind 4 (wrap:
records over half of a 1 MiB WAL ring) is a known failure on main, kept in
crashmc.run as an expected exit 1: the third record wraps to offset 0 over
the second, acknowledged and not merged (v2b_log's guard misses at + n ==
the low water, where v2w_live reads 0).

What it does not prove. Exhaustive means every outcome of the pending
writes at the points within the bounds; points past them are sampled, and
the workload is one fixed sequence of small blocks, so states it does not
reach (deep tries at the default bucket, rings that wrap, kept and pipelined
layers, imports) are not covered. Assumed: 512-byte sectors are atomic;
fsync makes every write issued before it durable, and nothing written after
it reaches the media before it returns; no write lands somewhere else and
nothing rots (bit rot and misdirected writes are tests/store/v2_dst.sh mode
X's). The device is simdisk through store/v2_sim.tl and v2_wal_sim.tl, not
the real file seam (store/v2_file.tl, v2_wal_file.tl, uring.tl): files are
never created, grown or renamed and directories never fsynced (state.v2 and
wal.v2 are created without a directory fsync), the WAL's syncer is the
simulated one, and merges run in-line, so no forked merge is ever in flight
beside another (disk3's stager restart, bugrev/d3x_r3_merge_inflight, does
not run over simdisk; the flip check above is what would catch two flips
from one free list). Reader pins are not modeled (bugrev/v2_retired_reopen
passes). The server and its children start from a process that ran the
configuration and `v2_setup` but no store call, so a fault that needs a
cold process image before setup is not modeled.

## 6. Processes and pipeline

tl0 has no threads, so every stage off the validator thread is a forked process
that talks over `MAP_SHARED` SPSC rings with futex wake (the rfr_* and spv_*
pattern). Handoffs inside the validator process are typed with session types.

```mermaid
flowchart LR
  RPC[RPC front workers x16-48: decode, ecrecover] --> ADM[admission process: pool checks on a reader epoch]
  ADM -->|ring| SEL
  subgraph VAL[validator process: the serial chain]
    SEL[select] --> EX[execute block N, state cache] --> SEAL[seal, finalize N]
  end
  EX -->|keys ahead| PW[prewarm x4: io_uring batched reads]
  PW -->|pages| EX
  EX -->|dirty keys per tx| RW[root workers x4: buckets, keccak256_many]
  RW -->|storage roots| SEAL
  SEAL -->|logical record| WAL[(wal.v2, fdatasync on the syncer)]
  SEAL -->|delta layer| MG[merger: CoW pages, superblock flip]
  MG --> SV[(state.v2)]
```

### 6.1 Reader epochs

Forked readers are off on the v1 disk node because a child's view goes stale
and a freed page can be reused under it. v2 fixes both by construction. Pages
are immutable once written (copy-on-write). Every reader process holds an
epoch: the superblock generation it reads plus the delta layers newer than it,
all in shared memory. The merger reuses a page only below the oldest live
epoch. This is what lets admission, prewarm and root workers be processes.

### 6.2 Stages

| Stage | Where | Typed as | Takes off the serial chain |
|---|---|---|---|
| Intake: decode, ecrecover | RPC front workers (TL_RPCW up to 63; 32 over a disk store) | FrontReq (exists) | |
| Admission: nonce, balance, expiry | one admission process on a reader epoch (the split mempool, TL_SPLITVAL; on v1 behind TL_SPLITVAL=1, §6.2.1) | `Adm { Seen -> Admitted / Rejected }` | 15% |
| Prewarm | 4 processes | a `Sent -> by on_done; Sent -> by on_lost` pair, `parks` | first-touch waits |
| Build | validator | `Build` (exists) | |
| Roots | 4 root workers, root-ahead | `Sent / on_done` per owner range | 31% |
| Seal, finalize | validator | `Blk { -> Built; Built -> Rooted; Rooted -> Logged; Logged -> Durable; Durable -> Applied }` | |
| WAL fsync | syncer | KvLog's shape | |
| Merge, checkpoint | merger process | `Merge { Planned -> Written -> Synced -> Flipped }` | 26% |

The `Blk` session makes "acknowledged before its log flush", "committed twice"
and "reused a root that was never computed" compile errors. The order of blocks
(N before N+1) stays a runtime check. Handoffs across processes are plain u64s
on rings and are not typed; each side's job table is (`parks`, `drain`).

### 6.2.1 The admission process

**On v1, measured.** With `TL_SPLITVAL=1` the disk node forks the split
mempool process (node/spv.tl), which owns the RPC, the front workers,
gossip intake, sender recovery and the RPC pool, and runs every admission's
`pl_exec` on its own copy of the state; the validator thread only drains
the `ready` ring (`spv_pump`). Its reads go through `store/eng.tl` in reader mode
(`eng_reader_on`, `kv_reader_on`): its own 512 MiB kv pool over the newest
valid superblock, every device write refused (exit 68). The owner reuses
pages a checkpoint freed, so a reader's tree can reach a page that now holds
something else; the parent record's checksum (seeded with page number and
gen) catches it, `kv_cslot` marks `kv_bad` instead of exiting, and `eng_vget` /
`eng_next` reload the newest superblock and read again (at most 64 times in a
row, then halt 67). Any superblock since the open gives the right value: a
key written since the open is in the reader's tables (forked with the
owner's, which never evict, then every block's write set replayed from the
`state` ring), so a key it reads from disk was not written since the open;
`sb_store_load` checkpoints at open so no older superblock is read.

Measured on bloat10gf (REAL_STATE.md "Intake: 32 front workers, the split
mempool over the disk store"): admission leaves the validator thread
(`vr_poll` 19-25 s per run, against 0.2 s of `spv_pump`), but the build's
execution went from ~168 to ~220 µs per transaction and the node landed
less than with 32 front workers on its own thread (cold -189 tx/s [-321,
-56], warm -306 [-577, -35], N=3). The split's validator thread spends 62%
of its time in state roots against 46%: it builds bigger blocks back to
back, more of them before their parent finalized, and roots those twice
(§4.1). On v1 the split stays behind `TL_SPLITVAL=1` until one root per
block exists. The admission process also hands its store reads to the
validator
(`store/warm.tl`): each account or slot it reads from the store goes on the
`ready` ring ahead of the transaction (type 3) with the block of the superblock
it was read from, and the validator answers its own misses from those
entries before the store. It may use an entry only when that block is at
most its own committed block (`kv_block`): a key missing from its
never-evicting tables was not written since the open, so its value at any
superblock since then is its value now; a forked child keeps the `kv_block`
it was forked at. A check build (`SDK_WCK=1`) reads every entry it uses from
the store as well and exits 61 on a difference: a bloat1gf run used 235,150
entries, all equal.

**On v2: the ring protocol.** The three rings stay (one writer, one reader
each; records `len u64 | type u64 | payload`, padded to 8):

| Ring | Direction | Records |
|---|---|---|
| `gin` | validator → admission | peers' transaction batches, as received |
| `ready` | admission → validator | `WARM` (the keys it read and their values, each with the epoch it read them at), then each transaction that turned pending, in nonce order, with its hash and recovered sender; replaced hashes |
| `state` | validator → admission | `EPOCH { block, epoch, layer }` per finalized block, and `BLOCK { raw, receipts }` for the RPC |

On v1 the `state` ring carries every block's write set (the mirror stream,
~40 B per write) because the admission process keeps its own copy of the
state. On v2 a block's writes are already a delta layer in shared memory
(§7), so the ring carries only the epoch: the superblock generation plus the
delta layers up to `block`. The admission process keeps a small record cache
tagged with the epoch each record was read at, and on an `EPOCH` record drops
the cached keys the new layer's sorted key list holds. `WARM` entries go into
the validator's cross-block cache (§3.1) under the same rule as on v1 (an
entry's epoch no newer than the validator's view), so admission is the
first prewarm (§3.2) of every transaction it admits.

**Reader epochs without atomics.** A shared table has one cache line per
reader process, written only by that reader: the epoch it has pinned, or 0.
The merger reuses a page freed by superblock `g` only once every live slot
shows 0 or an epoch newer than `g`. tl0 has no fence, and x86 TSO lets a
reader's page load pass its own pin store, so pins make reuse under a reader
rare but cannot exclude it. Correctness comes from detection, as on v1: the
page index holds every page's checksum and gen, a read of a reused page fails
that check, and the read runs again at the newest epoch. Delta layers are
memory, not pages, so each layer slot carries a generation word (a seqlock):
the merger writes it odd, then the layer, then even; a reader loads it, then
the entries, then again, and retries on a change. Stores stay in order and
loads stay in order under TSO, so neither needs a fence.

**Session types.** Inside the admission process:

    session AdmView {               // one batch of admissions under one epoch
        -> Pinned by adm_pin;       // the newest published epoch, pinned in our slot
        Pinned: adm_read;           // reads need a pinned view
        Pinned -> by adm_unpin;     // slot back to 0: the merger may reuse
    }
    session Adm {                   // one call a front worker posted
        -> Seen by adm_take;        // taken off its ring
        Seen -> by adm_admit;       // pending or queued: answered with the hash
        Seen -> by adm_reject;      // answered with the error
    }

`AdmView` makes a read without a pinned view, and a pin never released (a
reader that holds back every merge), compile errors. `Adm` makes a call taken
off a ring and never answered, or answered twice, compile errors; the worker's
done word moves past an entry only in `adm_admit` / `adm_reject`. Handoffs over
the rings stay plain u64s, as everywhere else (§6.2).

### 6.3 The build itself (shared path)

With the stages above, the serial chain is selection, execution and seal. The
in-memory node spends 36 µs per transaction there (root 9). To reach ≤ 24 µs:

- **Continuous building:** build block N+1 while N is rooted, logged and merged.
  Today the cadence waits (VG_BLOCK_MS 550, build deadline 300 ms).
- **Parallel build:** the TL_PAR / vpx workers (verification only today,
  TL_PAR_BUILD 0) execute the selected transactions on a reader epoch, and the
  builder replays the records whose reads still match. TIP-20 transfers between
  distinct senders conflict only on fee and token totals.

These touch propose.tl, import.tl and vpx.tl, which the in-memory node links.
They land only with a box A/B (scripts/bench-box/ab.sh, 95% interval above
zero), and should help both nodes.

Measured (REAL_STATE.md "Build path", 2026-11-23), and what it changes:

- On txgen's load the in-memory node's blocks were capped by classification
  (a quadratic walk of the expiring-nonce lane, fixed), not by execution or
  the cadence. With it fixed and the idle children forked without the state
  (else the in-memory node passes MEM_CAP=24G on bloat1gf), the build is
  **28.9 µs per transaction** at ~8,300 a block: execution 22.0, root 5.9,
  classification 2.4, seal 1.7. The view is ~40.8 µs a transaction: the
  cadence still waits 85 ms of each 340 ms view, and finalization takes 12%
  of the thread.
- Execution is the lever: 22 of the 24 µs budget. The parallel build as it
  exists (a speculative child forked per block, building on the warm TL_PAR
  workers) loses on a 13 GB state (63 µs of execution a transaction: the
  fork copies what the child writes), so the parallel build needs a
  persistent builder process on a reader epoch (6.1), not a per-block fork.
- Keccak is 17% of the thread (mapping slots and each 0x76 transfer's
  replay hash, which classification and execution both compute), and 0x76
  classification (13%) runs on the thread because the recovery workers
  classify only other types.
- Continuous building, as "build at once while the pool holds a block",
  changes little once builds fill their deadline (one run: +5%, blocks
  alternating ~2,500 and ~10,000); the remaining gain is overlapping
  finalization and the root with the next block's execution.
- Constraint: docs/scorecard.txt's hand_written_lines (49,487) and
  trusted_fns (954) are at their maxima, so new build-path code goes in
  checked files, and a checked file that calls into propose.tl or import.tl
  (@legacy) needs a @trusted forwarder, which the cap leaves no room for.

## 7. Writes, delta and merge

- A finalized block's writes become one **delta layer** in shared memory:
  eng_layers.tl's skip list, rehomed into a memfd so the merger and the readers
  see it, ordered by `(owner, hslot)`. A read checks the cache, then the delta
  layers newest first, then the pages.
- The **merger**, a forked process on its own core, runs every K blocks. It
  takes the oldest layers and collapses repeated writes (Rust's masking: a hot
  key written every block hits the disk once per merge). It rewrites only the
  touched pages (split at 100%, join below 50%), their bucket headers and the
  top table's changed pages, writes them with O_DIRECT in ascending runs,
  fsyncs, flips the superblock and frees the layers. It never blocks a block:
  if it falls behind, the layers grow up to a budget (default 2 GiB); past it,
  finalization waits, and a counter shows it.

Expected: commit and checkpoint, 26% of the thread → ~1 µs/tx (the append).
Device writes per transfer from ~75 KB (v1: random 4 KiB copy-on-write leaves
and node pages) to ~2 KB (est.: hot pages rewritten once per merge).

## 8. Import

- **Parallel by partition.** W workers (default 8) read the dump in stripes,
  hash keys with `keccak256_many`, and spool records to 4,096 partitions by
  owner and the top nibbles of `keccak(slot)` (STORAGE.md 3.6; mojempo's
  waves).
- Each partition is sorted in RAM, cut into FS/FA pages and buckets, its
  subtries built bottom-up, and its sealed pages written at their final
  offsets. The top table is merged last.
- No trie nodes below D, no per-slot history (Rust writes ~100 of its 159.5
  B/slot as block-0 changesets and history), no Preimages table.

Expected: v1 takes 864 s on one core at 201k entries/s. mojempo's import does
1.29M entries/s and #763's page build 0.9M slots/s per core, so 10 GiB becomes
disk-bound: ~7.5 GB written once plus the spool, **≤ 180 s** (est.), writing
≤ 1.6x the final size.

## 9. Code map and landing order

New files link only into `STATE_FILES=disk2` (node/sources.sh), so the full
validator and follower stay sha256-identical, and every landing shows it. New
store code is checked tl0 (`@total`, `@span`), never `@legacy`.

| File | What |
|---|---|
| store/pages.tl | FA, FS and CODE pages (from #763), strict fences |
| store/v2_index.tl | page index, top table, bucket depth |
| store/v2_root.tl | bucket rehash, top-table update, root workers |
| store/v2_wal.tl | logical WAL and recovery |
| store/v2_delta.tl | shared delta layers, reader epochs |
| store/v2_merge.tl | the merger process |
| store/v2_import.tl | parallel import |
| store/uring.tl | io_uring with a pread fallback; simdisk's batch API |
| store/v2.tl | the engine API the node calls |
| node/state_disk2.tl | the node binding (`STATE_FILES=disk2`; deleted, disk3's node/state_disk3.tl replaced it) |
| tests/store/v2_*.sh | crash DST, kill test, root differential against mpt_mem and the oracle |

Landing order, each stage measured and recorded in REAL_STATE.md before the
next:

1. **M1, layout and import:** pages, index, buckets, the full root from pages,
   parallel import, and the node binding on v1's in-order pipeline. Scoreboard:
   datadir, import, cold read per tx, tx/s.
2. **M2, persistence off the block path:** WAL, delta layers, merger, one root
   per block.
3. **M3, roots:** resident top, bucket rehash, root workers, root-ahead.
4. **M4, reads:** cross-block cache, prewarm, io_uring.
5. **M5, admission and intake:** reader epochs, the admission process, front
   workers past 16 (shared code: box A/B).
6. **M6, build:** continuous and parallel build (shared code: box A/B).
7. **75-100 GiB**, which needs ~450 GB free (dev-georgios has 119 GB free on
   2026-11-23: a box, or space freed), then networked on AWS. The 75 GiB
   stage reruns on every disk2 milestone in the real-state bench thread.
   100 GiB runs on a box with scripts/storage/stage100.sh: on 2026-11-24
   disk2 imported bloat100gf in 1,235 s into a 64.1 GB datadir (38.1
   B/slot), while Rust's import had not finished after 3,131 s and 449 GB
   (REAL_STATE.md, "100 GiB"). Its load was OOM-killed at MEM_CAP=24G
   until the record cache's table stopped growing with the store
   (173c2d18); it now does 4,596 cold and 4,580 warm tx/s at 24G with a
   16.2 GB peak (REAL_STATE.md, "disk2 memory"). The validator thread shows
   no read waits, so
   store/uring.tl's batch reads stay unwired. Rust's 100 GiB import does not
   finish inside a box's 2 h, and a datadir cannot move between boxes.

### 9.1 M1 as built: the engine API (store/v2.tl)

What M1 landed, for the M2 and M3 builders. Return 0 is ok; other codes
follow store/eng.tl's (2 corrupt, 4 the newest commit damaged, 6 locked or
open, 7 no datadir, 8 slots for an account that does not exist after the
batch, 9 a staging cap, 12 not open). A page whose checksum differs from the
one its parent holds sets `v2_bad` and, by default, exits 94.

| Call | What |
|---|---|
| `v2_create(path, flags)` | a fresh datadir committed at block 0 (flags 1: slot preimages) |
| `v2_open(path)`, `v2_close()` | open loads the superblock, the meta chain, every index chunk and TT page, rebuilds the summaries above each bucket depth, frees the pages nothing names, and recomputes the root against the superblock's |
| `v2_account(addr, dst136)`, `v2_slot(addr, slot, out32)`, `v2_code(hash, dst, cap)` | committed reads: an index bisect in RAM, then one 4 KiB page |
| `v2_slots_iter` / `v2_next`, `v2_accounts_iter` / `v2_next_account` | hashed order; raw slot keys only with preimages |
| `v2_put_account`, `v2_del_account` (the account and all its slots), `v2_put_slot` (zero deletes), `v2_put_code`, `v2_set_meta` | **stage**: a block's writes, in RAM (262,144 accounts, 4,194,304 slots, 65,536 codes or 16 MiB per batch) |
| `v2_root_pending(out32)` | **root**: dirty buckets rebuilt from their leaves (pages read through the index), the summaries on their paths fixed, storage roots into the account leaves, then the account trie; reversible (an undo log) |
| `v2_commit(block)` | **commit**: touched FS and FA pages rewritten copy-on-write, dirty TT pages and index chunks, the meta chain, fsync, the other superblock, fsync. M2 replaces this with the WAL append and the merger |
| `v2_abort()` | drop the staged writes |
| `v2_root(out32)`, `v2_block()`, `v2_meta(dst256)` | the committed root, block and meta |

As built, against §2: index entries are 24 bytes (owner k1 8 | first key k2
8 | page id u32 | checksum u32), so one sorted run serves every owner;
buckets are key ranges of the owner's run, not page-aligned (a bucket of 40
leaves would waste most of a page); a trie gets D ≥ 1 once it has more than
2 × 512 leaves, D the least depth with at most 512 leaves per bucket on
average, and its summaries at depths 0..D are in RAM (80 bytes each), level
D's on TT pages (40 bytes each, 101 per page). The account trie is a trie
like the others (t = 0). The meta chain names the index chunks, every live
trie's TT pages, the codes and 256 bytes of meta, and is rewritten whole by
each commit.

Import (store/v2_import.tl) is §8 with forked workers and no holes: page ids
come from the parent per partition over a pipe. The datadir tool runs on v2
through store/v2_eng.tl (eng.tl's API over v2; `scripts/harness/build-datadir.sh`
with `V2=1`), and `STATE_FILES=disk2` bundles (`scripts/harness/pack.sh`)
carry it with `bin/DATADIR_V2`, so tl-datadir makes Store Format 3
datadirs (`D/tempolang/state.v2`; `TL_DATADIR_V2=1` from the repository).
Knobs: `TL_V2_WORKERS` (default: the CPUs the process may use),
`TL_V2_BUCKET` (512), `TL_V2_PREIMAGES` (off).

The node binding, node/state_disk2.tl, is node/state_disk.tl one for one
over this API (the cache over the store, the root reuse, the abort marks),
on v1's in-order pipeline. One difference: v1 makes every stored slot of a
destroyed account a record by its raw key; without preimages v2 has none,
so that destroy stops the node (exit 97) instead of guessing. Post-Cancun
SELFDESTRUCT only destroys accounts created in the same transaction and
EIP-161 only deletes empty accounts, so a live chain does not reach it.

Measured at M1 (docs/REAL_STATE.md, "Datadir v2, M1", bloat10gf at
d4dfb20a, N=3 against Rust): import 101 s (Rust 529), datadir 6.91 GB
(27.7), but the load is 424 cold / 432 warm tx/s (Rust 33,752 / 33,536; v1
1,326 / 1,628) with the node reading 26 KB per cold transaction. The
profile is the next milestones' list: v2_root_pending is 73% of the
validator thread, each root rebuilds every dirty bucket from its pages
(leaf rehash 47%, page decode 19%), and one state is rooted up to three
times per block (begin, build, finality). Open takes 3.5 s (every index
chunk and TT page, 470 MB, and the summaries' rehash). What M1 leaves:
level arrays and trie slots are a bump allocator (a rebuilt or wiped trie
leaks its old space until restart); the meta chain is rewritten whole per
commit; v2 keeps no page cache of its own; genesis_collisions is not
counted on v2 imports; db-state and dump-lines need slot preimages.

Tests: tests/store/v2_dst.sh (crash DST over simdisk, every root against
mpt_mem from scratch, canaries), tests/store/v2_import.sh (v1 against v2
import roots, dump-lines byte for byte), tests/node/state_disk2/run.sh
(disk2 against full, restart; `GROUP=disk` with v1's state_disk).

### 9.2 M2 as built, stage 1: the WAL, delta layers and an in-process merge

What landed (store/v2_wal.tl, v2_delta.tl, v2_merge.tl, the devices
v2_wal_file.tl and v2_wal_sim.tl), for the M3-M6 builders:

| Call | What |
|---|---|
| `v2w_open(path)`, `v2w_create(path, flags)` | v2_open (or create) plus `wal.v2` beside `state.v2` (`<name>.wal` beside any other name; made and fallocated, 1 GiB and its header page, when missing; with `v2w_prewrite`, TL_V2_PREWRITE=1 in the node, both halves then written with zeros and synced while the WAL has no id, so every record's fdatasync overwrites written blocks instead of converting unwritten extents; zeros are no record, a header without the magic ends the log as unwritten blocks did), then recovery: every whole record after the superblock's block replayed and checked against its root; 16 when the WAL file's header names another datadir |
| `v2_finalize(block)` | the staged batch final: rooted (the pending root is reused), its logical record appended, its fdatasync handed to the WAL's syncer while it is kept as a delta layer and a merge may start; returns once the syncer answered (durable). The simulated device syncs at that wait (canary 20 skips it). Replaces `v2_commit` for the node (`v2_commit` returns 14 while layers wait) |
| `v2m_merge()` | every layer into pages; `v2_finalize` calls it at `v2w_k` layers (32), `v2w_budget` layer bytes (2 GiB) or half the ring |
| `v2_finalize_given(block, root32, srs, srn)` | disk3 with r3 (docs/engine/disk3.md 4): the staged batch final with the caller's root and no `v2_root_pending`: non-PUT fields from the stored records, storage roots from `srs` (72-byte records as `r3_sroot_get` gives them: hashed owner, root, exists; an owner with staged slots and no record reads zero, unknown, until merged), WAL record and layer under `root32`, `v2_root_c` set to it, wiped owners' tries dropped, nothing kept, no trie made or deepened. From then on the RAM summaries and TT pages describe the superblock's block M and layers M+1..F carry none; each merge (in-line ones too, a close's included: `v2m_merge` runs as `v2m_merge_g` then) drops the wiped owners' tries, roots its layers itself and halts (V2_HALT + 23) unless that is `v2_root_c`, which checks the given root, and a forked merge exports its summary changes (`v2g_export`, a shared mapping made before the fork) that the adoption imports (`v2g_adopt`). `v2_finalize` returns 17 once a process used it; 19 when a record's exists is not the batch's |
| `v2g_buckets(block, buf, n)` | before `v2_finalize_given(block, ...)` (or `v2_finalize_kept(block)`): r3's records (296 bytes each: st, D, bucket, owner, the bucket's V2_SE summary, a LEAF's V2_VE value) of every bucket of a v2 trie the block touched, kept by that finalization; a given-roots merge installs a dirty bucket's record (of a merged block, made at the trie's depth) instead of rebuilding it from its leaves, every TL_V2_RECHECK-th merge (default 16; every merge with `v2g_selfcheck`) rebuilds and compares instead (V2_HALT + 26, exit 119, on a mismatch); the given-root check stays on. 0, 9 (not whole records, too many, or one out of range), 12 (docs/engine/r3.md, "Flat merges") |
| `v2_given_settle()` | after `v2w_open` (recovery leaves the summaries at the newest replayed block): every layer merged and adopted, so pages, TT pages and summaries describe the same block before an r3 provider reads them |
| `v2w_close()`, `v2w_drop()` | a clean close (merge first) or a close that writes nothing (recovery replays) |
| `v2w_config(k, budget, ring)` | before open |

- **The record** is the block's sorted dirty list after its root: per staged
  account its first 176 bytes (address, haddr, op, nonce, balance, code
  hash, cc), per slot its owner's index, hslot, value and raw key (104 B),
  new codes and the 256-byte meta; a 512-byte header with the WAL id, seq,
  block, parent root, root and a checksum. Records are 512-byte aligned and
  mirrored in the two halves of the ring (v1's KvLog does the same), so a
  copy that rots after its acknowledgment is read from the other instead of
  ending the log early. The superblock names the WAL id, the low water (the
  first record after its block) and that record's seq (bytes 120-143).
- **Delta layers** hold each finalized block's post-state records, sorted:
  accounts as PF_AR records with op and exists, slots as (owner, hslot,
  value, raw). Every read of the committed state in v2.tl goes through them
  newest first: v2_account, v2_slot, v2_code, the iterators (a merge of the
  page stream and the owner's overlay), and the bucket leaves a root rebuilds
  from (pages under the layers' leaves). A wipe hides older slots. Those
  lookups go through one union of the live layers (store/v2_delta.tl
  `v2lu_*`): two sorted arrays of references to each key's newest entry,
  accounts by haddr (with a bit for an owner a layer wiped) and slots by
  (owner, hslot), merged with each appended layer and rebuilt after a drop
  or a pop. The merge finds each layer entry by galloping from the last one
  and copies the union's references between them in bulk, so an append
  costs a few comparisons per layer entry rather than one per union entry;
  a layer's wipe of an owner skips that owner's older slots the same way. A lookup or a bucket's
  leaves is one binary search, not one per layer: v2-core's profile at
  7d9b0d34 put 29% of the validator thread in per-layer searches during
  root planning, with up to 32 layers live.
- **Apply** (v2b_apply) keeps the root's summaries and promotes, deepens or
  drops tries as v2_commit does, before any page is written; the merge only
  writes pages, TT pages, index chunks and the meta chain, then flips the
  superblock. Its root over the pages and the collapsed layers must be the
  committed one, else it halts (exit 116) rather than write another state.
- **Sessions**: `Blk { -> Built; Built -> Rooted; Rooted -> Logged; Rooted -> Durable (replayed); Rooted -> (dropped); Logged -> Durable; Durable -> Applied }` and `Merge { -> Planned; Planned -> Written; Planned -> (cancelled); Written -> Synced; Synced -> Flipped; Flipped -> (done) }`.
- **Not yet:** the fdatasync is inline (not on the syncer) and layers are
  not in shared memory. The forked merger and reader epochs are §9.3, one
  root per block §9.4. The root workers
  (store/v2_root.tl, M3) read pages, and each job carries the layers'
  leaves for its key range (§4.2), so v2_root_pending uses them with or
  without layers.

Tests: tests/store/v2_dst.sh modes D, C, X (the M2 path: random blocks,
power loss at a random op of a third of the finalizes, bit rot and
misdirected writes) at buckets 512, 4 and 2, with and without preimages; a
power loss at every disk op 1-64 of a finalize; WAL canaries 11-14 (an
acknowledgment before the fdatasync, a replay that drops wipes, a merge that
leaves the low water behind, a merge without the pages' fsync), each
caught. tests/store/v2_kill.sh: SIGKILL at random times on a real file, every
reopen at the last acknowledged block or the one after, with every read equal
to the model. tests/node/state_disk2/run.sh runs the node over it.

### 9.3 M2 as built, stage 2: the forked merger and reader epochs

- **The merge is off the block path** on a real file (store/v2_merge.tl).
  A finalize starts a merge at `v2w_k` layers (32), half the layer budget
  or a quarter of the ring by forking: the child holds the node's state as
  of the fork, merges every layer it has into pages taken only from the
  free list (the block path writes no pages, so nothing else allocates),
  fsyncs, flips the superblock and exits. The node keeps finalizing into
  newer layers and reading through its old index, whose pages the child
  never writes. At a later block boundary, once the child has exited with
  status 0, the node adopts the new superblock (`v2m_adopt`): it reloads
  the index, the codes and the meta chain, takes the TT page ids of every
  trie it still has as of the fork (TT dirty flags are cleared at the fork,
  so a page changed since is rewritten by the next merge; tries made,
  rebuilt or deepened since get every TT page rewritten), drops the merged
  layers and recomputes the free list. A finalize waits for a running merge
  only past 4 `v2w_k` layers, the whole budget or half the ring
  (`v2m_stat(2)` counts those stalls). Before it forks, every root-ahead
  round (§4.3) is answered (`v2r_ah_wait`): a round planned over an index
  an adoption replaced may read pages the free list now holds. A close
  waits and merges the rest;
  a close that writes nothing (`v2w_drop`) kills the child, and recovery
  finds whichever superblock it made durable. The job is typed: `V2MJob {
  -> MjLive by v2m_fork; MjLive -> park / unpark; MjLive: v2m_exited; MjLive
  -> by v2m_reap; MjLive -> by v2m_kill; parks v2m_job; drain v2m_abort;
  outlives; }`. On simdisk (one process's memory) merges stay in-line.
- **Reader epochs** (§6.1). A process forked from the node keeps the index
  of the superblock generation the node had adopted and reads its pages.
  Before forking one, the node reserves it a slot in a shared table
  (`v2e_reserve`, already pinned at that generation, so no adoption can
  race the reader's start); the reader takes it (`v2e_take`) and gives it
  back (`v2e_unpin`), typed `V2Pin { -> Pinned by v2e_take; Pinned -> by
  v2e_unpin; }`; the node releases the slot after reaping the reader
  (`v2e_release`). At each adoption a page the new superblock stops
  naming is retired with the generation that last named it, and joins the
  free list only once every pinned reader holds a later generation. Each
  slot word has one writer at a time (x86 TSO, no atomics). A reader's
  view is the node's state at its fork (index and layers, copy-on-write);
  a reader that must follow new blocks advances (§9.6).
- **Fixed with it:** a superblock written by `v2w_open` for a datadir
  without a WAL (an import's) named meta page 0 when the process had not
  written the meta chain itself, so a node stopped before its first merge
  left a datadir that did not open (rc 4). `v2_load_chain` now sets the
  meta pointers from the superblock it opens.

Tests: tests/store/v2_kill.sh: the datadir is made without a WAL and opened
twice with no blocks, then SIGKILL at random times (merges in flight, with
4 root workers), every reopen at the last acknowledged block or the one
after; mode D on a file (every root against mpt_mem, reads against the
model, reopens that kill a merge in flight, forked readers that check
their stale view after two adoptions) at buckets 2 and 4, with and without
preimages; canaries 15 (adoption ignores reader epochs) and 16 (adoption
keeps the TT page ids of the fork), each caught. tests/store/v2_dst.sh
keeps the in-line merge under every crash class.

### 9.4 One root per block, as built (§4.1)

node/state_disk2.tl and node/state_disk2_kept.tl keep every sealed block's
rooted batch instead of dropping it when the next block is built:

- **Kept layers.** `v2_keep_root` (store/v2_wal.tl) turns the rooted staged
  batch into an unfinalized delta layer above the finalized ones; its
  summary changes become a kept segment of the undo log (store/v2.tl
  `v2_seg_base`, `v2_seg_pop`, `v2_seg_keep`), so a later root undoes only
  its own changes. The binding keeps a batch when the block is sealed with
  the root it computed still valid, and also at a root between blocks (a
  block's check of its parent after an overlay switch) while nothing is
  kept, so the chain recovers after a block that could not be kept. Over
  kept layers a root between blocks is not kept: that state is another
  fork's or the finalized head's (the proposer rewinds after sealing), and
  a layer that undoes the kept blocks made their finalizations fail (on
  bloat10gf, 49 such layers per 65 blocks, and 35 of 65 finalizations
  rooted again from staging). A batch with a wipe is
  never kept (a later batch that puts the account back would not bring back
  the slots the wipe hides; a destroy also halts without preimages).
- **The invariant.** The tables' state is the store's committed state, then
  the kept layers in order, then every listed record at its current value:
  a keep empties the lists, every write and every overlay switch lists what
  it changes. So a root stages only the listed records whose value is not
  the kept layers' (`sd2k_skip`): the next block stages its own writes, not
  its parent's again.
- **Finalization without a root.** At a finalization the binding proves the
  finalized state is the committed state plus the bottom kept layer: every
  listed record, and every unlisted record of the layers above it, holds
  the value it has with only the bottom layer applied (its value after in
  that layer; else its value before in the lowest layer above that holds
  it, known from that layer's base or from the block's journal). Then
  `v2_finalize_kept` appends the record encoded from the layer, fdatasyncs
  it and makes the segment permanent; nothing is rooted. Otherwise every
  kept layer is dropped (its segment undone, its records listed again) and
  the block is rooted and finalized from staging, as before.
- **Not kept:** trie promotion, deepening and drops happen only at a
  finalization from staging with no kept layer (the kept segments' undo
  entries name trie records), so an owner that grows past two buckets while
  every block is kept stays a whole trie (correct, slower to root).
- **Measured:** not yet on bloat10gf (see REAL_STATE.md).

Tests: tests/store/v2_dst.sh modes U and V (kept roots over simdisk, roots
against mpt_mem, pops, finalization from a kept layer or from staging,
reads through the kept layers, power loss in the finalizations) and
canaries 17 and 18; tests/node/state_disk2/run.sh's overlay workload
(random parents, switches, drops, aborts, finality, restarts) against
STATE_FILES=full, ending with 48 pipelined blocks of which at least 40 must
be finalized from their kept roots (47 in every seed run).

### 9.5 Forked readers, as built (§6.1)

The split mempool process (TL_SPLITVAL, node/spv.tl; on by default for a
disk2 bundle, scripts/harness/tempo) reads the disk2 store. At open
node/state_disk2.tl sets `st_fork_rd` 1, and when TL_SPLITVAL=1 reserves
the reader's slot (`v2e_reserve`: its pins hold the pages and the delta
layers the reader will be forked with; the slot is given back if no
process takes it within 8 adoptions). In the forked process (`st_fork_rd` 3)
the first `st_back` makes it a reader (node/state_disk2_rd.tl): it lists
nothing, plans no root-ahead (the root workers are the node's), refuses
new codes, takes the slot (`v2e_hold`) and moves to the node's newest view
(`v2e_advance`, §9.6). It advances again at every adoption, so the node
can free what older views held. A read that meets a page freed in a race
(a checksum mismatch, soft in a reader) reads again after an advance, up
to 8 times (exit 98 past them). The view may lag the node's by up to a
merge. That is enough because the reader's tables hold every key a block
wrote since the open (copied at the fork, or a write set the mirror stream
replays), so the store is asked only for keys no block wrote since.

### 9.6 Shared delta layers and reader views, as built (M2 stage 2)

store/v2_delta.tl's arena (16 GiB, NORESERVE), its layer table and a
64 KiB control page are `MAP_SHARED`, mapped at `v2_open` before anything
forks. Only the process that mapped them writes them (`v2l_mine`); in any
other process (the forked merger, a reader) a reset, pop or drop changes
its own view only.

- **Ids.** Every layer gets an id that is never reused and lives in table
  slot id % 4096. A process's view is a private list of ids
  (`v2l_ids`). A drop shifts the list and moves no bytes (it used to
  compact the arena).
- **The ring.** The arena is a ring written at `v2l_hw`. Bytes are reused,
  and their pages freed (`madvise(MADV_REMOVE)`), only below the oldest
  retained id: the node's oldest live layer, or the oldest one a live
  reader pins, as of the reclaim before the last (a reader's pin store may
  still be in its store buffer). A pop gives its bytes back only while
  no reader pins anything. A pin whose process is gone is cleared.
  Past 4,096 retained ids, or a full ring, an append returns 9.
- **The published view.** After every push, pop, promote, drop and
  adoption the node writes its view to the control page under a
  seqlock: generation, layer count, finalized count, pending layer, the
  oldest live id, and the id of every layer.
- **Reader API** (store/v2_merge.tl). `v2e_reserve()` (node, before the fork)
  pins the generation and the oldest layer the child inherits.
  `v2e_take(slot)` or `v2e_hold(slot)` (reader) records its pid.
  `v2e_advance(slot)` (reader) pins the published view's oldest layer and
  generation, loads that generation's index when it changed
  (`v2_rd_load`), then takes the view's layers as its own and rebuilds
  its union, retrying a torn view or a page freed before its pin was seen.
  `v2e_view(out)` returns generation, layers, finalized layers, the pending
  layer's id + 1 and block, and the newest block. `v2e_unpin` (reader) and
  `v2e_release` (node, after the reap) clear the pins. A pin may be held
  as long as a reader needs, such as a sealer holding its parent's view
  for about 2 blocks; the node just reuses nothing it holds.
- **The pending layer.** `v2_pub_pending(block)` (node) writes the staged batch,
  sorted as a root sorts it, as a layer that is not one of the node's
  layers, and publishes its id. Its slot entries and every PUT account's
  fields are final. A non-PUT account's fields and every storage root are
  set only when the batch is rooted. A reader reads it with `v2l_id_na`,
  `v2l_id_ns`, `v2l_id_ae`, `v2l_id_se` and `v2l_id_block`. The next append clears it.
- **A reader's reload.** On a generation change a reader reloads the new
  generation's index chunks. One that never roots (node/state_disk2_rd.tl's
  readers: the split mempool process, TL_PAR's workers) skips the TT pages
  and the summaries above them (store/v2.tl `v2_rd_index_only`): its reads
  go through the index, the pages and the layers, never the tries. A
  reader that roots reloads every TT page too, as an open does (about 1.1 s
  on bloat10gf). The pending layer is
  not called from node/state_disk2.tl yet: build-path's sealer
  (node/sealer2.tl) will publish it and hand the kept layer back
  (`sd2_keep_from`).

Tests: tests/store/v2_kill.sh's mode D on a file forks a reader every few
blocks, alternating two kinds. Epoch readers check their fork-time view
after two adoptions. Advancing readers move to the newest view until two
adoptions and check a digest of every account and slot against the one
the node published for the view's newest block. When a view names a
pending layer, its slot entries must equal that block's final layer. At
least one advancing reader must match across an adoption, and at least
one pending layer must be checked. Canary 23 (the node ignores pins) and
canary 30 (an advance keeps the old generation's index) are caught at
seed 1. tests/store/v2_dst.sh's modes, including the kept-root ones, give
the same results as before.

Also: a pop of a kept layer leaves the delta-layer union stale and
rebuilds it at its next use (37f83d09).

### 9.7 The pipelined store (W3, TL_PIPE=1)

Retired with STATE_FILES=disk2: node/state_disk2_pipe.tl and
node/sealer2.tl are deleted. The pipelined store is disk3's now, in
[docs/engine/disk3.md section 10](engine/disk3.md#10-the-pipelined-store-w3-tl_pipe1-with-tl_d3_r31);
what follows is the record of the disk2 one.

The store side of the pipelined validator (node/state_disk2_pipe.tl over
node/sealer2.tl; off unless TL_PIPE=1 at the store's open). Block N's
root is made in a sealer process while the node executes N + 1 over N's
state (disk3's side, where r3's workers make it, is node/state_disk3_pipe.tl:
docs/engine/disk3.md section 10):

- pp_st_defer(N), with N still open (state.tl's st_in_block, before
  ovl_seal: the kept-layer binding takes each record's value before the
  block from the open block's journal): N's listed records staged and kept
  as the waiting layer with no root (store/v2_wal.tl v2_keep_defer), the
  sealer asked for its root by the layer's id (ring kind 5). ovl_seal then
  keeps nothing more for N; N + 1 begins after it (ovl_open of N's
  provisional digest, state_begin_block with parent root 0) and reads
  through the waiting layer (its accounts' storage roots read as unknown).
  Refused (nonzero, nothing changed) with the pipeline off, a layer already
  waiting, no sealer, a wipe or no room: the caller roots N as before.
- The sealer roots the layer over the kept chain below it: its view taken
  only below the layer's id (store/v2_merge.tl v2e_advance_lim), the batch
  staged from the layer (v2_stage_layer), rooted with root workers of its
  own over regions of its own (store/v2_root.tl v2r_own), exported
  (v2_seg_export) and kept in its own tries at once. It never moves past
  the superblock generation it was forked at, and exits on any failure
  (the node forks another after adoptions, finalizations from staging and
  keeps it rooted itself).
- pp_st_attach(N, out): the export applied as the layer's segment and its
  accounts' rooted fields (v2_keep_attach); refused or lost (the sealer
  dead, past 30 s), the node roots the layer itself as the sealer would
  (v2_root_waiting: the layer veiled, store/v2_delta.tl v2l_veil, since a
  root reads every account it does not PUT and its storage root from the
  state below the batch) and attaches that. pp_st_ready is the non-blocking
  poll; pp_st_drop pops N's layer (and any above it), relisting its records.
- A root out of turn (any state_root), a finalization of the waiting layer
  and a finalization from staging (which drops every kept layer) attach
  the waiting layer first (sd2p_settle): slower, never wrong. After such a
  finalization the pending block is kept again from its layer's entries
  (state_disk2.tl sd2_rekeep, its root checked against the one given out),
  so its own finalization later is from its kept layer.
- The attach never writes account entries a forked reader may be reading
  (the split mempool process reads the waiting layer through the shared
  arena while the node attaches): v2_keep_attach writes the rooted entries
  to a new place in the layer arena, after the layer's bytes, and then
  names it in the layer's table with one aligned store, so a reader that
  takes an entry's address (v2l_acct) copies the old entry or the new one
  whole. In place, v2_sa_ar zeroed each record before writing it, so a
  read in between saw an account with no balance, nonce or storage root.
  With no room in the arena and a reader pinning a view the attach is
  refused and the node halts rather than tear a read (canary 42).
- Record-cache eviction (node/state_disk2_ev.tl) with a block above the
  committed state: the pipelined node always has one pending when it
  commits, so the quiet commit the eviction waits for never comes and the
  tables would grow without bound. At a commit with no block open, nothing
  journaled and no new code listed, over the budget, the tables are emptied
  but for the records something above the committed state names: every
  kept layer's entries, every live overlay's records, every listed record,
  and every slot of a complete pinned account (sd2e_evict_pinned). The
  binding keeps the tables as the store's view (the waiting layer too) plus
  the listed records, so every other record holds the store's value. The
  pins are copied out in slab order and put back in that order (a kept
  layer's entries stay sorted by pointer), each holder's pointer moved to
  the new place, and the kept layers' codes read again from the store. The
  expiring-nonce ring and seen set (state_disk2_hot.tl) are synced only from
  unpinned records, so they keep the committed state's values; the next
  sync starts at the first ring slot passed over.
- A storage check (EIP-7610) of an account whose slots are not all
  records no longer loads them (ST_BK_LOADALL needs raw slot keys, which
  the pages keep only on a datadir with slot preimages): disk2 links its
  own bk_state_has_storage (state_full.tl's walk staged as
  sf_has_storage_tab, src-tl/node/sources.sh) that answers from a record
  holding a value, else from the store's slots through every delta layer
  (a value whose hashed slot no record holds). Before, every such check
  without preimages stopped the node (exit 97, printed as a destroy's): a
  waiting-layer account (its storage root unknown until the attach) or one
  an eviction dropped, even with empty storage. A destroy still loads, and
  without preimages halts at a slot on the pages (the layers keep every
  slot's raw key).
- Tests: tests/store/v2_dst.sh modes p and P (canaries 41 and 42) and
  tests/node/state_disk2/run.sh's pipelined runs (PIPE_ONLY=1 for them
  alone): the pipeline with a 1 MiB record budget (evictions with pins,
  every root alike) and on a datadir without preimages (no destroys).

## 10. Sources

- Rust tempo and reth: tempo 697ea978, reth 31d05e14. HashedStorages is dupsort
  under `keccak(addr)`; AccountsTrie and StoragesTrie are packed
  (BranchNodeCompact, 6 B of masks plus 32 B per hash); 8 prewarm threads run
  16 transactions ahead into a cross-block cache; the sparse trie is kept
  across blocks, with 32+32 proof workers; persistence runs on its own thread
  every ~25 blocks.
- mojempo exp-disk5 (5db296b), exp-store and exp-uring; zempo
  docs/MULTI-REGION.md.
- tempolang PR #763 (pages.tl: 54.87 B/slot without preimages, 88.85 with them,
  on bloat1g), eng_layers.tl (c17d77e7), docs/STORAGE.md, docs/REAL_STATE.md.
