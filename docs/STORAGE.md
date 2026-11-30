# Disk-backed state engine

(Nov 28 2026: datadir v1 (Store Format 2: store/kv.tl, trie_db.tl, eng.tl, eng_layers.tl, filedisk.tl, warm.tl), the STATE_FILES=disk node over it (node/state_disk.tl, node/store_load.tl) and their drivers and tests were deleted; datadir v2 (STATE_FILES=disk2) and disk3 replaced them. What this document says about them is history.)

This is the design of tempolang's disk-backed state engine. It holds state much
larger than RAM: the target is 1,644,399,996 storage slots (the 100 GiB
state-bloat dump) on a 64 GB box, with fast import, an incremental state root
per block, crash safety, and persistence of what changed instead of whole
snapshots. Section 1 measures where the store layer stands, section 2 sets the
targets, section 3 is the design, and sections 4 to 6 give the API, the
verification and the landing order. "(est.)" marks arithmetic that has not been
measured yet; every measured number names its command and box.

## 1. Where it stands

### 1.1 What exists

| Layer | File | What it is | Limits that matter at 1.6B slots |
|---|---|---|---|
| Node state | `src-tl/store/state.tl` | open-addressing record slabs: an account record is 304 B and a slot record 152 B, plus 8 B cells at 2x the record count, fixed at `st_config` | about 184 B of RAM per slot, so 1.64B slots need about 300 GB; the defaults are 4.2M accounts and 16.8M slots |
| Memory tries | `src-tl/store/mpt_mem.tl` | one MPT per account; a leaf or extension node is 128 B and a branch 256 B, plus the path and the value | about 320 B per leaf (est.); an 8 GiB pool (`MM_POOL`) |
| Snapshots | `src-tl/node/snap.tl` | `TLSNAP02`: the whole state as a stream, 144 B per account and 64 B per slot; loading rehashes every key and rebuilds every trie | O(state) to write and to load; 733 MB for mainnet at block 48,874,499 |
| KV | `src-tl/store/kv.tl` | a copy-on-write B+tree of 4 KiB pages, a WAL in two mirrored halves, a double superblock, page checksums held by the parent, a CLOCK pool | see the kv.tl limits below |
| Persisted trie | `src-tl/store/trie_db.tl` | reth-style: only branch nodes are stored (`BranchNodeCompact`), keyed by nibble path; leaves come from the hashed tables | per root, at most 262,144 items (`TD_ICAP`, exit 94) and 64 MiB of node puts (`TD_UCAP`, exit 95); hashing is scalar `st_keccak256`, with no `keccak256_many` and no prefetch |
| Persisted state | `src-tl/store/state_kv.tl` | `state.tl` with `st_pmode=1`, over kv tables 1 to 9 | `state_open` loads every account and slot into the slabs, then runs `td_full_root`: O(state) RAM and time |
| Devices | `filedisk.tl`, `simdisk.tl` | a real file (pread, pwrite, fdatasync, optional O_DIRECT) and a simulated crashy device | simdisk holds two full images in RAM, so it is for DST only |

kv.tl's limits at 1.6B slots:

- A slot's leaf entry is 114 B: a 16 B header, the 64 B key, the 32 B value and a 2 B slot.
- An internal entry is 96 B, so a node has at most 42 children.
- One block's batch must fit in half the log, or the process exits with code 77.
- The disk size is fixed at init, and a full disk exits with code 78.
- A checkpoint rewrites every dirty leaf as a whole 4 KiB page.

`STATE_FILES=full`, which the validator, follower and replay builds use,
links no persistence: store/state.tl is memory only (`st_pmode`,
`st_persist_*` and `drivers/state_kv_stub.tl` were deleted). Snapshots
(`snap.tl`) are its only persistence; disk3 is the datadir v2 node.

The crash DSTs in `tests/store/` are good, and they stay the base:

- `kv_dst` injects power loss with lost, torn, garbage and reordered writes, and also bit-rot, misdirected writes and stale pages. It has 9 canaries.
- `state_crash` and `trie_db_dst` inject power loss into the persisted state. They check that the model, `state_root_full` and `td_full_root` agree.
- `state_kill` sends SIGKILL to a process writing a real file.

All of them run with thousands of keys. No test compares trie_db's root with
`mpt_mem`'s incremental root on the same random workload. Every store file
ends in `@legacy`, and meter reports `store checked 180 trusted 1138 legacy
15936` (1.0% checked).

### 1.2 Measurements

Every run is `tests/store/root_bench.sh` on main `4c2c9da9`, which drives
`src-tl/store/drivers/root_bench.tl`:

1. Load the accounts. Every 10th account is a contract with 100 storage slots on average.
2. Run blocks of random account and slot writes, half of each. Each block's incremental root and commit are timed.
3. Checkpoint, kill the process, reopen it, and compute the root from the stored nodes.

The device is filedisk with buffered I/O, on the hosted Hand (5 cores, 14 GB
RAM, NVMe-backed volume), and the open is lazy.

| Run | Slots | Load entries/s | Disk B/entry | Writes/block | Root ms/block | Commit ms/block (max) | Writes/s | Reopen | Peak RSS |
|---|---|---|---|---|---|---|---|---|---|
| `root_bench.sh 1000000 20 10000 10 100 40000 16384 64 0` | 10.0M (+1M accounts) | 185,910 | 256 | 10,000 | 373 (p50 371) | 708 (2,733) | 9,251 | 1.0 s (full scan) | n/a |
| `root_bench.sh 10000000 20 3000 10 100 262144 49152 256 1` | 100.1M (+10M accounts) | 113,787 (967 s) | 256 (28.3 GB) | 3,000 | 507 (p50 503) | 151 (1,126) | 4,557 | 88 ms (lazy) | 1.25 GB (1 GiB pool) |
| same with 10,000 writes/block | 100.1M | | | 10,000 | exit 94 (`TD_ICAP`) | | | | |

What the numbers show:

- **Bytes on disk.** At 10M slots, kv plus trie_db takes 256 B per entry, the same as zempo (41.9 GB for 163.8M slots, 256 B per slot). reth takes 25 GB for the same 10 GiB dump, 152 B per slot. The extra bytes come from:
  - the 64 B hashed key, repeated in every slot entry;
  - the 16 B entry header;
  - B+tree pages about 70% full after random inserts;
  - trie nodes that store every hash twice, in the node and in its parent;
  - the preimages table (table 7), which adds one more entry per slot.
- **Import.** The load is staged commits of 2,000-entry chunks with an incremental root per chunk. It runs on one core at 186k entries/s at 10M slots and 114k/s at 100M, slowing as the tree outgrows the pool. zempo's import runs at 295k/s (1,644,399,996 entries in 5,569 s).
- **Per-block writes and root.** A block of 10,000 random writes takes 1.08 s at 10M slots, about 108 µs per write.
  - The root is 37 µs of that per write: 212 ms per block for the account trie, 124 ms for the storage tries, and 31 ms reading the touched leaves.
  - The commit is the other 71 µs: every dirty leaf is a 4 KiB copy-on-write page.
  - At 100M slots, 3,000 random writes per block take 658 ms, about 219 µs per write. The root is 507 ms of that (385 ms storage, 102 ms account), and the commit 151 ms. CPU is 307 ms per block, so about half the block is waiting on reads.
  - At 100M slots with 10M accounts, a block of 10,000 writes exits with code 94 (`TD_ICAP`): an account-trie root over 5,000 random changes needs more than 262,144 items. That is a cap per block, and it has to go.
- **Open.** The lazy open takes 88 ms at 100M slots, and the full scan 1 s at 10M. The full `kv_open` scan and `state_open`'s load of everything are O(state).

The brief compares against reth's 25 GB and zempo's 41.9 GB, but both are
datadirs for the **10 GiB** dump, which has 163,841,068 slots (zempo
`docs/MULTI-REGION.md`, "The 100 GiB import and the datadir's size"). For the
100 GiB dump:

- zempo's datadir was 420.7 GB, measured.
- reth's would be about 250 GB at 152 B per slot (est.).

So the targets below are per slot, and they hold at both sizes.

## 2. Targets

The targets are for the 100 GiB dump (1.64B slots over 4 TIP-20 tokens, plus
the nonce ring) on a box with 64 GB of RAM, 8 to 16 cores and NVMe, and for
mainnet load (about 350k accounts and 10M slots at block 49.75M).

| Metric | Today (kv + trie_db) | zempo | reth | Target |
|---|---|---|---|---|
| Disk bytes per slot | 256 | 256 | 152 | **≤ 60 without slot preimages, ≤ 95 with them** (about 100 GB and 155 GB at 1.64B) |
| Disk bytes per account (EOA / contract) | about 300 (est.) | n/a | n/a | **≤ 64 / ≤ 112** |
| RAM | O(state): 184 B per slot in slabs once opened | 17.5 GB peak during import | n/a | **an explicit budget, 24 GB by default**; the only O(state) part is the page index, 16 B per page (0.4 GB at 1.64B) |
| Import | 186k entries/s at 10M, 114k/s at 100M, 1 core | 295k/s on 1 core; 941 GB written | n/a | **≥ 1M entries/s on 8 cores** (1.64B in ≤ 28 min), writing **≤ 2.5x the final size** |
| Commit and root, mainnet block (≤ 500 writes) | n/a | n/a | n/a | **≤ 10 ms** at p99, including the WAL fsync |
| Commit and root, 10k random writes at 1.64B | 1.08 s at 10M; exit 94 at 100M (3k writes: 658 ms) | n/a | n/a | **≤ 150 ms** at p50 and ≤ 300 ms at p99; no block waits on a merge |
| Startup from the datadir | O(state) (`state_open`) | n/a | n/a | **≤ 5 s** at 1.64B, plus a WAL replay of at most 64 blocks |
| Crash | DST at 10^3 to 10^4 keys | | | an acked block is durable; recovery yields a prefix of the committed blocks; DST at every op class, and a kill test at 100M slots |

## 3. Design

The design rests on three ideas:

1. **Hashed flat state in sorted pages, with writes buffered.**
   - Slots are keyed `owner ‖ keccak(slot)` and accounts `keccak(addr)`, in pages sorted by that hashed key.
   - A block does not touch pages. It appends to the WAL and lands in a delta index in RAM.
   - A background merge rewrites only the pages the delta touches.
2. **A separate trie-node store of compact subtrie pages.** It is reth-style, but smaller:
   - It stores only branch nodes, and each hash only once, in the parent.
   - Leaf hashes are recomputed from the flat page. That page already holds the changed slot's siblings, because they share its hashed prefix.
3. **The root is computed per block over the sorted set of dirty keys.**
   - Every flat and trie page that the dirty paths need is read ahead in one io_uring batch.
   - The pages are then hashed level by level with `keccak256_many`, across every trie the block touches.

```mermaid
flowchart LR
  EX[executor / state.tl cache] -->|read miss| RD[read path]
  EX -->|block writes| ST[staged block]
  ST --> RT[root: sort dirty, prefetch, hash by level]
  RT --> WAL[(WAL: logical block record, fdatasync = ack)]
  WAL --> DELTA[RAM delta index]
  DELTA -->|budget or timer| MERGE[background merge]
  MERGE --> FP[(flat pages)]
  MERGE --> TP[(trie pages)]
  MERGE --> SB[(superblock flip, WAL truncate)]
  RD --> DELTA
  RD --> PC[page cache] --> FP
```

### 3.1 Data layout

The datadir is one growable file, `state.eng`. Like kv.tl, it begins with a
double superblock and a WAL region, followed by pages. The page size is a
format constant: 4 KiB at first, with 16 KiB to be measured.

- Every page starts with `kind | owner-of-range | gen | checksum`.
- Whatever points to a page (the page index or a parent) holds its checksum too, as in kv.tl, so a lost, stale or misdirected write is caught.

**Flat storage pages (FS).** These are sorted by `(owner32, hslot32)`, where
`owner = keccak(addr)`.

- A page holds a run of one owner's slots, and stores the owner once per page, not once per entry.
- An entry is `shared-prefix u8 | hslot suffix | value-len u8 | value`, with the value's leading zeros stripped.
- The bloat dump's values are all 1,000,000 (3 bytes), and mainnet slots are mostly small integers or addresses.
- A bloat slot then costs `1 + 29 + 1 + 3 + 2 (directory) ≈ 36 B`, against 114 B in kv.tl today.
- Bulk load fills pages to 100%. The merge keeps them at least 75% full: it splits a page at 100% and merges siblings below 50%.

**Flat account pages (FA).** These are sorted by `haddr32`. An entry is:

- a varint nonce;
- the balance with its leading zeros stripped;
- a flags byte for which of code hash, storage root and TIP-1108 commitment are present;
- each present field as 32 B.

An EOA is about 32 + 1 + 9 + 1 = 43 B (est.), and a contract about 107 B.

**Trie pages (TP).** There is one trie per owner, plus the account trie.

- Nodes at nibble depths `[0, d_top)` live in the **top table**. For a small trie that is one small page; for a large trie it is the hot cache.
- Below `d_top`, nodes are grouped into **subtrie pages**. A page holds the whole subtrie under a 2-nibble path, in DFS order, and splits into child pages when it overflows.
- A node is `state_mask u16 | branch_mask u16 | ext-len u8 + ext nibbles if an extension leads to it | 32 B hash per branch child`.
- Hashes of leaf children are not stored; they are recomputed from FS or FA.
- A node's own hash is not stored: it is in the parent, and the root hash is in the superblock.

In a random 16-ary trie there are about 0.38 branches per leaf; zempo measured
63M branches and extensions for 164M leaves. Nearly every branch other than
the root has a branch as its parent, so the trie costs about
`0.38 × (32 + 5 + page overhead) ≈ 15 B per slot` (est.). In trie_db today it
costs about 80 B per slot (est.): each hash is stored in the node and in its
parent, and each key is a full nibble path.

**Code.** Code pages are keyed by `hash32` and chunked as in tables 5 and 6.

**Preimages.** These are optional.

- Account preimages (20 B each) are always kept.
- Slot preimages cost 33 B per slot and are kept only when the datadir is created with them, because only `db state --format json` needs raw slot keys (see 3.9).

**Meta.** Meta lives in the superblock: the format version, the block, the
root, the opaque meta bytes (up to 256 B) and the root of the page index.

**Page index.** This is a sorted array with one entry per FS, FA and TP page:
`(first key prefix 8 B, page id u32, checksum u32)`, about 16 B per page.

- At 1.64B slots and about 100 GB, that is about 25M pages, or 0.4 GB of RAM.
- It is loaded at open with one sequential read.
- A lookup is a binary search and then one page read.

### 3.2 Writes, WAL and merge

Each block goes through four steps:

1. **Dirty list.** The executor's block writes, already deduplicated by the state cache, become a sorted dirty list of `(hashed key, new value | delete | wipe-owner)`.
2. **Root.** The root is computed (3.3), and the trie-node changes are kept in RAM.
3. **WAL record.** The engine appends `block | parent root | root | dirty list | meta bytes` to the WAL, with values compressed, then runs `pwritev` and `fdatasync`. The block is acked only after that.
   - The record is logical: trie nodes are not logged, because they can be recomputed from the dirty list.
   - At 10k writes per block it is about 10k × 40 B = 400 KB. kv.tl today logs 2 × 104 B per record and every trie node.
4. **Delta.** The dirty entries go into the **delta index**, an open-addressing table keyed by hashed key whose entries are pinned until merged. The dirty trie nodes go into the **trie delta**.

**The merge** runs in a worker process: a fork with `MAP_SHARED` in the TL_PAR
style, since tl0 has no threads. It starts when the delta passes its budget
(4 GB by default, about 40M entries) or after N blocks.

1. Take the delta as a sorted run.
2. Walk the page index, and write every FS, FA or TP page with a change to a **fresh** page (copy-on-write). A page that the durable superblock reaches is never overwritten.
3. Write the new index pages, then `fdatasync`.
4. Write superblock gen+1, then `fdatasync`.
5. Truncate the WAL up to the merged block, and free the old pages.

This is kv.tl's checkpoint protocol with a flat index in place of a B+tree, so
its DST carries over. Blocks keep committing to the WAL and to a new delta
while a merge runs.

**Write amplification (est.).** With a delta of D random entries over P
pages, `P(1-e^(-D/P))` pages are rewritten.

- At 25M pages and D = 40M, that is about 80% of the pages: about 82 GB per 40M updates, or about 2 KB per update.
- At a benchmark rate of 50k slot writes per second, that is about 100 MB/s, well within NVMe bandwidth and off the block path.
- At mainnet's few hundred writes per block, a merge every few thousand blocks rewrites only the pages those blocks touched.

Two knobs trade write amplification for RAM: a larger delta, or two levels of
delta (L0 in RAM, and L1 as a sorted run on disk, merged into the pages once
it reaches about 10% of P). The baseline to beat is kv.tl today, which writes
one random 4 KiB copy-on-write leaf per write, about 4 KB per update, on the
block path.

### 3.3 State root per block

The input is the block's sorted dirty list, grouped by owner. The account trie
is done last, after the storage roots it depends on.

1. **Plan.** List the pages each dirty path needs:
   - The FS or FA page that holds the key. It holds the key's siblings too, since they share its prefix.
   - The trie pages below `d_top`, usually 1 or 2. At 1.64B slots, each of the 4 bloat tries has about 410M leaves and is about 7.1 nibbles deep.
   - With `d_top = 5`, the cached top is about 4 × 16^5 × 1.1 nodes × 550 B ≈ 2.5 GB (est.).
2. **Read ahead.** Every page that misses the RAM caches is submitted in one io_uring batch (`IORING_OP_READ`, O_DIRECT, into the page cache, queue depth 128), and the engine waits once.
   - Where io_uring is unavailable, a pool of `pread` calls on the merge workers is the fallback.
   - A block of 10k writes needs about 10k random flat reads and 15k trie reads of 4 KiB (est.), about 50 ms at 500k IOPS. Repeated keys and the page cache cut that.
3. **Hash by level.** Hash the changed leaves and their siblings from the flat pages. Then rebuild branches from the bottom up, deepest level first, across every trie of the block, giving each level's messages to `keccak256_many` (8 lanes on AVX-512) as `mpt_mem` already does.
   - That is about 6 keccaks per changed slot below the shared top (est.): 60k for a block of 10k writes, about 20 ms on one core. It splits across owners and first nibbles.
4. **Record.** The block's trie-node changes go into the trie delta.

There is no cap on items per root: buffers grow within the RAM budget, which
replaces `TD_ICAP` and `TD_UCAP`.

**Wiping an owner** (`eng_del_account`, selfdestruct, regenesis):

- The engine marks the owner wiped in the delta.
- Reads of that owner below the wipe's sequence number return empty.
- The root treats its storage trie as empty.
- The merge drops the owner's FS and TP page ranges.

That costs O(1) on the block path and O(the owner's pages) in the background.
Today `td_wipe` deletes entry by entry, and all of them must fit in one WAL
batch.

### 3.4 Reads and caches

A read looks in four places, in order:

1. the block's staged writes, in state.tl's cache (3.8);
2. the delta index;
3. the page index, then the page cache (CLOCK over 4 KiB frames, O_DIRECT);
4. the disk, with one read.

The executor reads accounts first. The prefetch hooks that exist
(`state_hint_*`, and a prewarm of the nonce manager like zempo's) can submit
io_uring reads ahead of execution.

The default RAM budget on a 64 GB box, split by `ram_budget_mib`:

| Part | Default | Scales with |
|---|---|---|
| Page index | 0.4 GB | pages (16 B per page) |
| Trie top (`d_top` levels) | 2.5 GB | the number of large tries |
| Page cache | 12 GB | the budget |
| Delta index and trie delta | 4 GB | the budget (the merge threshold) |
| state.tl record cache | 4 GB | the budget (about 20M hot slots) |
| WAL and staging buffers | 0.5 GB | block size |
| **Total** | **about 24 GB** | |

Bulk import uses up to 16 GB of sort buffers and nothing else.

### 3.5 Durability and recovery

A block's order is fixed:

1. Append to the WAL, then `fdatasync`, then ack.
2. Update the delta and the trie delta in RAM.

Pages are written only by the merge, copy-on-write, in this order: the pages,
an fsync, the superblock flip, an fsync, and only then the WAL truncate.

Recovery:

1. Take the newest valid superblock (checksum and gen chain, as in kv.tl).
2. Load the page index and check its checksum.
3. Scan the WAL from the superblock's block. Records carry `seq | gen | checksum` and are mirrored as in kv.tl, so a torn tail can be told apart from a damaged acked record (rc 3 or 4).
4. Replay each record through the normal block path. The recomputed root must equal the record's root.

The state after recovery is the last durable superblock plus an unbroken run
of WAL blocks: always a prefix of the committed blocks, with every acked block
in it.

- Startup costs the 0.4 GB index read plus a replay of at most one merge interval of blocks.
- When a fast restart matters, the merge interval is capped at 64 blocks of work, or by time.

**Deferred checkpoint tails (kv.tl today, the node's datadir v1).** A
checkpoint that a commit's dirty budget starts writes its pages and free
list on the block path, then hands the durability tail (fsync, superblock,
fsync, gen marker, fsync) to a syncer process (filedisk.tl, forked at
open, sharing only the file) and returns; the next commit or checkpoint
waits for it before writing anything (session `KvCkpt`: a `KvQuiet`
token, made only once no checkpoint is in flight, is what lets a commit
write the log, and starting a checkpoint consumes it). The device sees
the synchronous checkpoint's writes in the same order, so the on-disk
format and recovery are unchanged; what moves off the block path is the
writeback and the three device flushes, overlapped with the next block's
build. Commits made while a checkpoint is in flight (a log that keeps
them across the gen change) would overlap the commit too; that is a
format change, not made yet.

**The commit's log flush on the syncer, and its leaf prefetch (kv.tl,
the node).** With `kv_defer_on` a commit writes its log sectors (both
halves), hands the `fdatasync` to the same syncer (`sd_sync_send`: a
message that only flushes) and applies its batch in memory meanwhile;
`kv_log_wait` waits for the flush before the commit returns or starts a
checkpoint (session `KvLog`: `kv_log_append` makes a `KvLogFly` and only
`kv_log_wait` ends it, so no commit returns with its log in flight). An
acknowledged commit is durable as before and the device sees the same
writes in the same order: no format change. Before the log write the
commit also starts reading the leaves of its records in the tables
`kv_pf_tables` names (`kv_pf`: the internal nodes load as a get loads
them, the leaf page gets `posix_fadvise(WILLNEED)`); the node names
Preimages (table 7), whose hashed keys put a block's new slots on leaves
nothing else read. A hint: nothing on disk changes.

Bulk import sets `import-in-progress` in the superblock first. It clears the
flag only in the last superblock write, after every page and the index are
fsynced. `eng_open` returns 5 for a store that still carries the flag.

### 3.6 Bulk import (init-from-binary-dump)

The input is a stream of entries (`eng_bulk_account`, `eng_bulk_slot`,
`eng_bulk_code`) in any order. The import runs in three phases:

1. **Partition.** Hash `owner = keccak(addr)` once per account, memoized, and `hslot = keccak(slot)` in batches with `keccak256_many`, on W worker processes.
   - Each `(hslot, value)` goes to one of 4,096 spool buckets by `(owner, top 12 bits of hslot)`, written sequentially with large buffers.
   - That is about 1.64B × 36 B ≈ 59 GB of spool in the compact encoding.
2. **Build.** Each bucket is processed in key order, with workers in parallel:
   - Radix-sort the bucket in RAM. At 1.64B slots a bucket is about 15 MB, so 4 buffers per worker are enough.
   - Append its FS pages in order.
   - Give its sorted leaves to a stack-based MPT builder, which writes subtrie pages from the bottom up and returns the bucket's 3-nibble subtrie hash.
3. **Top.** Join each owner's bucket subtries into its storage root and top table, then build the account trie (the bloat dump has few accounts) and write the index and the superblock.

The import writes the spool plus the final store, about 59 + 100 GB, or 1.6x
the final size. zempo writes 941 GB for a 420 GB store. The CPU cost is about
2.5 keccaks per entry (the slot hash, the leaf hash and about 0.4 branches); on
8 cores with 8-lane keccak, that is under one core-hour for 1.64B entries
(est.). The import target (≥ 1M entries/s) is set by the disk, not by hashing.

**What runs today (eng.tl's sort-based loader, single process).** The
input is hashed and appended to four RAM sorters (kv.tl's kv_xs_*): accounts
and slots keyed like table 2 (an account's hashed address sorts just before
its slots), preimages keyed like table 7, and later the storage- and
account-trie nodes. A full sorter radix-sorts its entries and writes them as
one sorted run past the end of kv's disk; eng_bulk_finish merges each
sorter's runs, keeps the numerically larger value of a repeated key (reth's
rule), and builds the whole kv tree with kv.tl's bulk build (kv_bulk_*):
leaves filled in key order and written once, internal pages bottom-up with
their children's checksums, one table per stream, one superblock at the end.
Each storage trie, then the account trie, is built bottom-up over its sorted
leaves with a bounded stack (trie_db.tl's td_sb_*), with the same
BranchNodeCompact nodes and roots as td_trie_root. The store is the same in
meaning as the staged path's (same tables and encodings; tables 10 / 11 are
no longer written), so eng_open, every reader and incremental commits work
on it. The header's import flag is cleared after the superblock, and the
runs are cut off. Sorter RAM is about 768 B per expected entry, at most half
of the RAM budget. Not yet: worker processes, keccak256_many, 4,096 hash
buckets.

On the 1 GiB harness dump (22,777,212 entries, 1,457,744,168 bytes), RAM
4096, log 256, 5-core Hand, page cache dropped before each run, interleaved
before/after:

| Loader | Wall s | User s | Sys s | Peak RSS | File (allocated) | B/entry | Bytes written | Write amp. |
|---|---|---|---|---|---|---|---|---|
| v0 (staged chunks, main 4db91101) | 1,361.0 / 1,380.6 | 1,327.2 / 1,346.0 | 19.1 / 19.1 | 2,514 MiB | 8.69 GiB | 409 | 65.56 GB | 45.0x |
| sort-based | 79.8 / 84.0 | 70.9 / 75.5 | 7.0 / 6.9 | 2,071 MiB | 4.36 GiB | 205 | 10.04 GB | 6.9x |

Both give the same state root (3ecd59f2...8e96) and pass kv_verify after a
reopen. The writes are the sorted runs (about 4.4 GB) plus the final tree,
each written once.

### 3.7 I/O

- **Page cache.** Data pages use `O_DIRECT` and the engine owns the cache, so the RAM budget is real and the kernel page cache doesn't count twice.
- **WAL.** Buffered `pwritev` and `fdatasync`.
- **io_uring.** Raw `syscall6` (425 setup, 426 enter) with registered buffers for the page cache. Where io_uring is not permitted, as in containers that turn it off, the engine falls back to synchronous `pread` and `pwrite`.
- **Batched device interface.** `filedisk.tl` gains batched submit and complete, and `simdisk.tl` implements it with the same crash semantics, so DST covers batched I/O too.
- **Growth.** The file grows in 1 GiB extents with `fallocate`, so there is no fixed disk size, and no exit 78 as today.

### 3.8 Node integration (`STATE_FILES=disk`)

`state.tl` stays the executor's interface and journal. In disk mode it becomes
a bounded **record cache** over the engine:

- **Misses.** `st_aget` and `st_sfind` read through `eng_account` and `eng_slot` and insert a clean record.
- **Slot keys.** A slot record is keyed `(owner, hslot)` instead of a pointer to its account's record, so a slot can be evicted without its account.
- **Eviction.** Free lists and CLOCK eviction apply to clean records that nothing references: not the open block's journal, the overlays or the hints. Deletion is backward-shift open addressing.
- **Calls into the engine.**
  - `state_commit` passes the block's dirty records to `eng_commit` and marks them clean.
  - `state_root` calls `eng_root_pending`.
  - `state_destroy` calls `eng_del_account`.
  - `state_code` reads through a bounded code cache.

`state_full.tl`'s voter overlays and history ring stay as RAM layers over the
last committed engine state. They never write through before finalization.

Build and start:

- `node/sources.sh` gains `STATE_FILES=disk`, which links `store/eng*.tl`, `filedisk.tl` and `state.tl` in disk mode instead of `state_kv_stub.tl`.
- The validator and follower build scripts pass it through.
- Genesis and `F <dump>` go through bulk import, and the node opens the datadir at start instead of `U <snapshot>`.
- Snapshots stay for the memory-mode builds.

### 3.9 Open questions

- **reth's `db state --format json --limit N` order.** reth lists slots from `PlainStorageState`, in raw-key order. Byte-identical output needs one of two things:
  - slot preimages and a sort of the owner's slots, which is fine for small owners and O(owner) for a bloat token;
  - a raw-key index, at +40 B per slot.

  The datadir thread will confirm which owners the harness queries. Until then the default is preimages on, sorted on read.
- **Merge workers as forked processes.** Sharing the delta through `MAP_SHARED` is the tl0-native way, but the record cache needs care. A first version can merge inline between blocks with a smaller delta, and be measured.
- **Page size.** 4 KiB pages give the most entries per random read. 16 KiB pages give fewer index entries and better compression. Both get measured.

## 4. API

This is the API agreed with the datadir backend thread (a2afb516). It lands as
`src-tl/store/eng.tl`. Version 0 sits over today's kv.tl and trie_db tables;
the engine above replaces its internals, with a Store Format bump.

- All pointers are arena addresses.
- Keys are raw: the engine hashes them.
- rc 0 means ok unless noted.

```
eng_config(disk_mib, log_mib)                  before open; v1 grows the file instead
eng_open(path, ram_budget_mib) -> rc           0 ok | 2 corrupt | 3 acked commit lost | 4 newest commit damaged | 5 incomplete import
eng_close()
eng_root(out32)        eng_block() -> n        eng_meta(dst) -> len (<= 256)
eng_account(addr20, dst) -> 1|0                eng_slot(addr20, slot32, out32) -> 1|0
eng_code(hash32, dst) -> len+1|0
eng_slots_iter(addr20); eng_next(key32, val32) -> 1|0   raw slot keys, hashed-slot order
eng_put_account(addr20, nonce, bal32, codehash32, cc32_or_0)
eng_put_slot(addr20, slot32, val32)            zero = delete
eng_put_code(hash32, ptr, len)
eng_del_account(addr20)                        wipes storage in the same batch; later puts re-create
eng_set_meta(ptr, len)
eng_root_pending(out32)                        root of committed + staged
eng_commit(block) -> rc                        atomic; durable on return
eng_abort()
eng_bulk_begin(path, expected_entries)
eng_bulk_account(...), eng_bulk_slot(...), eng_bulk_code(...)   any order, zero slots skipped
eng_bulk_progress() -> entries
eng_bulk_finish(meta_ptr, meta_len, root_out32) -> rc
```

**Unfinalized block layers** (`src-tl/store/eng_layers.tl`, linked after
`eng.tl` in place of `tdb_kv.tl`). The datadir thread no longer restages
everything since the last finalized block on every block root:

```
eng_stage_end(block) -> rc                     freeze the staged batch as layer block; its root over the layer below
eng_root_at(block, out32) -> 1|0               a layer's root (or the committed root at eng_block())
eng_account_at(block, addr20, dst) -> 1|0      layers <= block, then the committed state
eng_slot_at(block, addr20, slot32, out32) -> 1|0
eng_code_at(block, hash32, dst, cap) -> len+1|0
eng_has_slots(addr20) -> 1|0                   committed storage root != empty trie root; no scan
eng_has_slots_at(block, addr20) -> 1|0
eng_commit(block) -> rc                        with layers: every layer <= block in one kv_commit
eng_drop_after(block)                          discard layers > block (a reorg)
eng_layers() -> n      eng_layer_tip() -> block
eng_config_layers(mib)                         before the first open: the layers' pool (default ram_budget_mib / 4)
```

- **Order.** Blocks increase: `eng_stage_end` at or below the newest layer (or the last commit) is rc 13, as is `eng_commit` of a block between layers. `eng_commit` above the newest layer stages the open batch as that block first. With no layers `eng_commit` is v0's (the staged batch as one commit).
- **Design: per-layer records read through.** A layer holds exactly the kv records a commit of its block would have written: accounts, preimages, slots, `td_stage`'s trie-node puts and deletes, codes, the block's meta, plus one wipe marker per `eng_del_account`. Each record is a version of its `(table, key)` in one skip list ordered as kv orders keys. The view at block v takes a key's newest version <= v, else kv. In the storage tables (leaves, nodes), a wipe at w hides older versions and every kv record under the account; an ordered kv cursor skips the account with one seek. `trie_db.tl` reads only through `tdb_*`, so `td_trie_root` over the newest layer's view computes the next root from that block's writes. The trie nodes of layer N-1 are its records: no copy, no per-layer node delta.
- **Cost.** One `eng_stage_end` makes the trie reads a commit-per-block engine makes for that block, each O(log records) in the skip list. `eng_dst o` checks that this does not grow with the chain: 128 layers, 4 writes each, over 256 accounts gave 107 trie items a block in the first quarter and 110 in the last.
- **Commit.** `eng_commit(k)` runs one `td_wipe` per account wiped in a layer <= k, then each key's newest version <= k, then Meta (k, layer k's root) in one `kv_commit`, which is atomic and durable on return. Newer layers and the open batch stay. If the records do not fit kv's batch it returns 10 and changes nothing: commit an older layer first.
- **Memory.** The layers live in one pool carved once per process from the arena. It is `ram_budget_mib / 4` (at least 1 MiB; kv's page pool takes half) or `eng_config_layers`. A layer that does not fit returns rc 9: the partial layer is dropped, the batch stays staged, and finalizing frees room. The fixed staging caps (`ENG_ACAP` and the rest) now bound one block's writes, not the writes since finalization.
- **Volatile.** Layers are RAM only: `eng_close`, a crash or a reopen drops them, and the committed state stays.

One process writes a datadir at a time, enforced with `flock`. The node calls
only `state_*`.

## 5. Verification

**Model and roots.**

- `eng_dst` runs random blocks of puts, deletes, wipes, re-creates, code and meta. After every commit, reads must match a map model and `eng_root` must match a from-scratch root (`state_root.tl` / `mpt.tl`).
- In node builds, `state_root` in disk mode must equal `mpt_mem`'s root for the same workload. A differential driver runs both seams side by side, on random workloads and on mainnet replay segments.
- Bulk import and the staged path must give the same root for the same data.
- `eng_dst l` runs random chains of layers with forks (`eng_drop_after`), finalization (`eng_commit(k)`), `eng_del_account` inside layers and reopens. After every `eng_stage_end`, `eng_root_at` must equal the model's from-scratch root and every read at a layer must match the model. `eng_dst k` cuts power at a random disk op during `eng_commit(k)`: recovery must give the previous commit or k, whole. `eng_dst o` bounds the trie work per `eng_stage_end` and `eng_dst p` fills the layers' pool. Canaries 6 (a view reads through the layers' deletes) and 7 (a view ignores wipes) must be caught.

**Crash DST.** The engine runs on simdisk with power loss at every op class:
data page writes, index writes, the superblock, WAL appends, fsyncs, the merge
and recovery itself. Faults include torn sectors, lost and reordered writes,
misdirected writes and bit-rot.

- An acked block is always present.
- The state equals the model at a prefix k, with acked ≤ k ≤ acked+1.
- Corruption is detected, never silent.
- Each of these canaries must be caught: ack before fsync, superblock before pages, freeing a page that is still reachable, skipping the WAL root check, skipping the recompute of leaf siblings, keeping wiped pages.
- A real-file SIGKILL test runs at 100M slots on a box.

**Proofs.** The engine's encoders, decoders, page directory and index carry
`@total`, `@range` and `@span` from the first PR. New files start checked,
not `@legacy`, and `scripts/meter.sh --check` holds the ratchet.

**Replay.** Mainnet full-state replay with `STATE_FILES=disk` must match the
root of every block, as `STATE_FILES=full` does today.

## 6. Landing order

1. This document.
2. `eng.tl` v0: the API over kv.tl and trie_db, with nothing loaded into RAM, plus `eng_dst`, crash and bulk-import tests. This unblocks the datadir thread.
3. `state.tl` disk mode as a bounded record cache, and `STATE_FILES=disk`: validator and follower builds, and the differential root test against `mpt_mem`.
4. The flat page store behind `eng.tl`: FS and FA pages, the page index, the WAL and delta, and an inline merge, with the crash DST extended to them.
5. Trie pages, roots hashed by level with `keccak256_many`, and the end of the per-root caps.
6. The parallel bulk loader, measured on a box at 1 GiB, 10 GiB and 100 GiB, against v0 and zempo. The single-process sort-based loader (kv bulk build, bottom-up tries, external sort; 3.6) has landed in eng.tl, measured at 1 GiB; worker processes and keccak256_many remain.
7. io_uring prefetch, the O_DIRECT cache and background merge workers, each with matched before and after runs.

Each step lands with its Results row (PR, commit, run) in
docs/ARCHITECTURE.md.
