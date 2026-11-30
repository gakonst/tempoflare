# State structure for 100k+ TPS on bloated state (10 GiB and 100 GiB, 24 GiB cap)

Agent 2 of the clean-slate swarm (lead thread c17488bd). Worktree `~/wt/store-structures` at tempolang main
**4f98d366** (2026-11-26). bbtree cloned at `~/src/bbtree` (**6b74e042**, 2026-11-23). Bf-Tree paper PDF at
`~/src/papers/bftree.pdf` (text: `bftree.txt`). Arithmetic: `~/engine/store_structures_calc.py` (run with
`python3 -I`). Tempo reference txgen presets read from `~/src/tempo` at **697ea978** (tempo v1.19.0).

Where each number comes from: **[doc file:line]** is cited from the tempolang repo at 4f98d366, **[paper]** from
the Bf-Tree paper, **[bbtree file]** from the bbtree repo, **(calc)** is my arithmetic in the script above,
and **(est.)** is a guess. I ran nothing on a bench box. The Hand is shared, and nothing I measured on it is
used as a result.

---

## 0. The answer

**Recommendation: a "radix-bucketed flat store".** Keep disk2's on-disk shape: flat hashed state in 4 KiB pages
sorted by `(keccak(owner), keccak(slot))`, a page directory in RAM, one read per cold key, no trie nodes stored
below the bucket depth, and a trie top held in RAM. Rebuild the in-memory side from scratch around three ideas:

1. **A record-level hot tier**, after Bf-Tree's mini-pages. It is a resident, open-addressed table of hot
   *records* in shared memory, including absent keys and dirty records. It absorbs reads and writes, so the
   serial thread never decodes a page or binary-searches an index. Lookups should take about 50-100 ns
   (est.), not the ~28 µs/tx that ring and seen reads cost today [REAL_STATE.md:3556].
2. **Writes absorbed in RAM, persisted as a logical WAL per block** (fdatasync = ack). A background
   copy-on-write merge rewrites the dirty buckets, then flips the superblock. disk2 already has this protocol,
   with DST coverage.
3. **Roots from the buckets the writes already loaded.** Each dirty bucket's subtrie is rebuilt from its leaves
   on root workers. Leaf hashes stay cached for churn-hot tries (the nonce ring). The top levels are hashes
   only, resident in RAM, and keccak256_many hashes them a level at a time.

Cold reads come off the serial path: io_uring prefetch is issued at admission or selection. For TIP-20, the
balance slot keys can be computed from the calldata.

**Why not the alternatives:**
- **LSM:** about 1 read per cold get, but 20-30× write amplification (est.), µs-scale CPU per get, and a
  second keyspace for trie nodes.
- **MDBX COW B+tree:** a ~4 KiB page per cold update per block, branch pages competing for the cap, and every
  trie branch stored and rewritten.
- **reth flat + sparse trie:** the same costs as MDBX. reth measured a 27.7 GB datadir and 8.07× import write
  amplification [REAL_STATE.md "Current"].
- **Pure hashed open addressing:** it scatters trie siblings, so it needs a separate trie-node store and pays
  one random IO per trie level.
- **Log-structured hash:** 13.5-27 GB of per-key index at 100 GiB, which breaks the 24 GiB cap, and it
  scatters siblings too.

The "simplest candidate" (fixed buckets, one read per lookup) turns into the recommendation once two things are
added: buckets addressed by the key's *prefix* rather than a second hash, and overflow handled by splitting
(a directory).

**Per-tx IO budget at 100k TPS** (§6):
- **txgen `tip20` (the benchmark):** about 0 cold reads per tx after the first ~6k keys. Writes come only from
  the merge, ~30-35 MB/s (calc).
- **Uniformly random existing recipients at 100 GiB:** 0.8-1.7 cold reads per tx, which is 84-170k read IOPS,
  plus ~0.4 GB/s of mostly sequential merge writes (calc).

Both fit within the 300k reads/s that io_uring measured at QD64 [REAL_STATE.md:1169-1206] and the ~1M IOPS
class of a PM9A3 (vendor class, est.).

**At 10 GiB the whole store fits:** 6.91 GB measured [REAL_STATE.md "Current"] against the 24 GiB cap.
Preloading it sequentially (~2 s at 3-4 GB/s, est.) removes cold reads entirely.

---

## 1. Workload: what one txgen `tip20` transfer touches

### 1.1 The load

The load is tempo's txgen `tip20` preset: `contrib/bench/txgen/helpers.nu:111-119` and
`presets/tip20/{base,recipient-users,nonce-expiring,fee-token-pathusd,auth-direct}.yml` at tempo 697ea978.

- **Sender:** `from: pool users, select: random`. 1,000 accounts per phase (LOAD_ACCOUNTS default 1000)
  [REAL_STATE.md:877].
- **Recipient:** `args[0]: pool users, select: random`. The recipients are the same 1,000 users, and
  `amount = 1`.
- **Token:** one of `TXGEN_TIP20_TOKENS`: 0x20c0…00 to 0x20c0…03, the four bloat tokens; 0x20c0…00 is
  pathUSD [scripts/storage/buildbench.sh:83].
- **Fee token:** pathUSD, named in the tx (`fee_token: 0x20c0…00`).
- **Nonce:** expiring (TIP-1106, T12+), random 64-bit nonce key, `valid_for_secs: 10`.
- **Auth:** direct, `gas_limit: 300000`.

### 1.2 State touched per transfer

I read this from source and did not trace it. Function names are given with their lines.

| # | Key | R/W | Per tx or shared | Where |
|---|---|---|---|---|
| 1 | pathUSD `balances[sender]` (fee payer) | R, then W twice (pre: −max fee; post: +refund) | per tx (hot user) | handler.tl:913 `hd_fee_check`, :993 `hd_fee_pre`, :649 `hd_bal_add`, :1066 `hd_fee_post` |
| 2 | pathUSD `balances[FeeManager]` | R/W | shared, delta window | handler.tl:993 (`hd_bal_add(…, hd_afm(), coll, 1)`) |
| 3 | FeeManager `collected_fees[coinbase][vtoken]`, validator token pref | R/W, R | shared | handler.tl:974, :1063-1066 |
| 4 | token `balances[from]` | R/W | per tx; the same slot as #1 when token = pathUSD (1 in 4) | pc_tip20.tl:502 `np_t20_transfer` → :311 `np_t20_move` → `tlg_tip20_core_do_transfer` |
| 5 | token `balances[to]` | R/W | per tx (hot user) | same |
| 6 | TIP-403 receive policy of `to` (slot 7 keyed by recipient), T6+ | R (usually absent) | per tx | pc_tip20.tl:102 `np_t20_inbound` → pc_lg_tip403_registry.tl:945-949 |
| 7 | token paused, policy id, currency; TIP-403 policy records | R | shared | pc_tip20.tl:71, :213; handler.tl:952 |
| 8 | Nonce precompile `seen[txhash]` | R (miss), then W (insert expiry) | per tx, **new random key** | pc_lg_nonce.tl:57 `check_and_mark_expiring_nonce` (S1) |
| 9 | Nonce `ring[ptr]` | R (old hash), W (new hash) | per tx | same (S2) |
| 10 | Nonce `seen[old_hash]` | R, W = 0 (**delete**) once the ring has wrapped | per tx | same (S1) |
| 11 | Nonce `ring_ptr`, `block_timestamp`, `pre_t11` | R/W, R, R | shared | same (S3, S5, S6) |
| 12 | sender account, ~a dozen precompile accounts, config commitments | R | sender per tx; the rest shared | ARCHITECTURE.md:6888 ("some 70 reads per transaction (config commitments, accounts and existence of a dozen precompile accounts) and four delta-window slot reads") |

Rewards (`np_t20_update`, pc_tip20.tl:1090) are gated off at T8+ (`np_t20_upd`, :1410). The keychain check
(`np_kc_authorize`, pc_sys.tl:41) uses transient storage only for direct auth.

**Per transfer, in distinct state keys (from source reading):**
- **Per-tx reads:** ~7-8 (sender account, 2-3 balances, receive policy, 3 nonce slots).
- **Per-tx slot writes:** ~5.75: 2.75 balances on average (3 when token ≠ pathUSD, 2 when it is) plus 3 nonce
  slots (an insert, an update and a delete).
- **Shared writes:** ~3 a block: the FeeManager balance, collected fees and ring_ptr.
- **Shared reads:** ~70 reads of hot config, all resident.

This agrees with "about 3 of the 5 slots a TIP-20 transfer writes are balances that already exist"
[REAL_STATE.md:538] (protocol nonces) and "the expiring-nonce ring: 2-3 per transfer" [DISK_NODE.md:65].

### 1.3 What that means for the store

- **The benchmark's working set is tiny:** 1,000 users × ≤5 token balances ≈ 5k slots, ~1k accounts, plus the
  nonce ring. "The hot set (1,000 senders, 4 tokens, the nonce ring: ~6k slots and ~1k accounts) is resident
  after the first block" [DISK_NODE.md:160]. Cold IO is only first-touch reads.
  - Rust reads 416 B per cold tx and 122 B per warm tx [REAL_STATE.md, cda3d973 row].
  - disk2 at 100 GiB reads 3,478 B cold and 414 B warm [REAL_STATE.md, "bloat100gf at MEM_CAP=24G"].
- **The bloat matters through three things,** not IO:
  - trie depth: each of the 4 token tries has ~41M leaves at 10 GiB and ~420M at 100 GiB, so ~6.3 and ~7.1
    nibbles (calc);
  - the CPU cost of any index or page lookup on the serial thread;
  - RAM pressure from structures sized by the state.
- **Nonce ring churn is the dominant write stream.**
  - With T11+ constants, CAPACITY = 3,000,000 and MAX_EXPIRY_SECS = 300 [examples/precompiles/nonce.tl:55-59].
  - At 100k TPS × 10 s validity, about 1M `seen` entries are live, and the 3M-slot ring wraps every 30 s.
  - So the steady state is ~4M leaves in one small trie, with 3 leaf changes per tx (calc). Every block
    dirties nearly every bucket of that trie.
- **The realistic worst case is the variant presets** `tip20_random_recipients` and `tip20_existing_recipients`
  [helpers.nu:140-145]:
  - "existing" makes ≥1 cold balance read per tx, uniform over 164M or 1.68B slots;
  - "random" makes a new-key insert per tx (a miss, then the bucket is needed for the root).

### 1.4 Record counts and sizes

| Dataset | Slots | Accounts | Measured datadirs |
|---|---|---|---|
| bloat10g(f) | **163,841,068** [STORAGE.md:93] | few: 10,000 signable plus precompiles | disk2 **6.91 GB = 42.2 B/slot**; Rust **27.7 GB = 169 B/slot** [REAL_STATE.md "Current"] |
| bloat75gf | 1,264,291,332 [REAL_STATE.md:256] | few | disk2 48.3 GB = 38.2 B/slot; Rust 197.3 GB = 156 B/slot [REAL_STATE.md 75 GiB table] |
| bloat100gf | **1,683,721,732** with genesis (a 107.76 GB dump) [REAL_STATE.md:1891-1893] | few | disk2 **64.09 GB = 38.1 B/slot**; Rust >449 GB when stopped unfinished [REAL_STATE.md:1906-1912] |

At 10 GiB the leaves are "173.8M leaves in five tries" [REAL_STATE.md:1233]. STORAGE.md's 1,644,399,996 is an
older generator's count.

| Record | Size |
|---|---|
| Logical slot | key `keccak(owner)‖keccak(slot)` = 64 B (32 B if the owner is per page); value 3 B (16,777,215) |
| Compressed in disk2's FS pages | ~36 B per slot entry, 41.2 B/slot for FS+FA [DISK_NODE.md 2.3] |
| Fixed 64 B record (32 B key + 32 B value) | **1.7×** the bytes of the compressed one |

Accounts are negligible in the bloat dumps. An EOA is ~43 B and a contract ~107 B [STORAGE.md 3.1].

---

## 2. Bf-Tree and bbtree

The repository is **not** a Bf-Tree. `XiangpengHao/bbtree` holds:
- an in-memory B-tree, a drop-in `BTreeMap`;
- `bbtree-store`: byte keys and values in heap pages under a memory budget [design/16-bbtree-store.md];
- `bbtree-mmap`: a map compacted into one position-independent file and searched where it lies
  [design/15-index-file.md].

Its author wrote Bf-Tree, and bbtree's design starts from it: "01 — Learning from bf-tree", source
microsoft/bf-tree @ ca61307 [design/01-bftree.md]. **The paper is Hao & Chandramouli, "Bf-Tree: A Modern
Read-Write-Optimized Concurrent Larger-Than-Memory Range Index", PVLDB 17(11):3442-3455, 2024**
(vldb.org/pvldb/vol17/p3442-hao.pdf).

### What Bf-Tree does [paper §3-5]

- **Mini-pages** separate cache pages from disk pages. A leaf page on disk has at most one in-RAM
  *variable-size* mini-page, 64 B to 4 KiB. It holds:
  - hot records (cached on a read with a probability of 1% by default);
  - buffered writes;
  - "phantom" records, which cache absent keys;
  - or, when the page is scanned, a mirror of the whole page.
- **Memory** is a circular buffer, like FASTER's hybrid log, with eviction at the head; a dirty mini-page is
  merged into its leaf page when it is evicted. Inner nodes are pinned in RAM and addressed directly; a mapping
  table maps page id to mini-page or leaf.
- **Concurrency:** optimistic latch coupling on inner nodes; locking a mini-page locks its leaf.
- **Durability:** a simple ARIES-style physiological WAL, flushed when full or every 1 ms by default, plus
  online snapshots that pause writes. It recovers from the snapshot plus a replay of the WAL [paper §5.7].
  **The evaluation disabled the WAL and fsync for every system** [paper §6.1-6.2].
- **Evaluation:**
  - Data: 200M records of 32 B (16 B key + 16 B value), Zipf 0.9, 50/50 read/write, 2 GB cache, 31 threads.
  - Machine: a 2.4 GHz CloudLab box, 128 GB RAM, and an NVMe PCIe 4.0 drive rated above 600k IOPS, with
    io_uring SQPOLL and direct IO.
  - Results: ~2 Mops/s at best. 2.5× RocksDB on scans, 6× a B-tree on writes, 2× both on point lookups
    (abstract; Fig. 6).
  - The paper's own caveat: the gains are for **small records**, on SSDs where parallel random 4 KiB writes
    run near sequential speed.
  - bbtree's own figures, on its own hardware: bbtree-store `get` takes 334 ns on 1 thread and 49 ns on
    8 threads, at 10M entries with 20 B keys and 32 B values [design/16-bbtree-store.md "Measurements"].

### What transfers to our problem, and what doesn't

| Bf-Tree idea | Fit for keccak-keyed state at 100k TPS |
|---|---|
| Record-level caching instead of page-level | **Take it.** Hashed keys put every hot record on its own page. Page caching costs 4 KiB per hot 40 B record (~100× waste); a record cache holds 25-100× more hot keys in the same RAM (calc). |
| Phantom (negative) records | **Take it.** About 1 per tx (TIP-403 receive policy, `seen[new]`), plus recipients of new-key workloads. |
| Absorbing writes in the cache, merged on eviction | **Take it,** but merge per *checkpoint*, not per eviction. The MPT needs each block's dirty set anyway, and durability comes from the per-block WAL. |
| Ordered B-tree with pinned inner nodes | **Not needed.** Keys are uniform, so a radix directory (the top bits of the hashed key) replaces inner-node search in O(1). Prefix order is still needed for trie siblings; buckets give it. |
| Circular buffer with second chance | A reasonable policy for the record tier. For tl0 it becomes one shared-memory arena with a CLOCK, written by one process. |
| Optimistic latch coupling, many writer threads | **Doesn't port.** tl0 has no threads: readers are forked processes over MAP_SHARED, and there is one writer. Seqlocks or epochs over single-writer shared memory are the analogue. |
| bbtree batch-interleaved lookups (`get_many`: prefetch a line, then yield to the next key) [design/14-blogpost.md "batch"] | **Take it** for the hot tier. Look up a tx's ~8 keys, or a block's keys, as one batch with software prefetch, so DRAM misses overlap. |
| bbtree-mmap file maps (open costs no work that grows with the map) | Useful for the page directory and trie top at open: one sequential read, used in place. |

---

## 3. The candidates

### 3.1 Parameters

| Parameter | Value |
|---|---|
| Datasets | 10 GiB = 164M slots; 100 GiB = 1.68B slots |
| Page | 4 KiB |
| Cap | 24 GiB for everything |
| Writer | one |
| Readers | R reader processes (prewarm, admission, root workers) |
| Keys | keccak-uniform |

### 3.2 Comparison

| | A. LSM (RocksDB leveled + bloom) | B. MDBX-style COW B+tree | C. reth: flat hashed state + stored branches + sparse trie | D. Fixed records in open-addressed 4 KiB buckets, RAM index, log-structured writes | **E. Recommended: radix-bucketed flat store** |
|---|---|---|---|---|---|
| **Cold point lookup** | ~1.05 IO: the data block, plus a 1% bloom false positive at ~4-5 levels (est.), with filters and index pinned. 4 KiB per IO | 1 leaf IO if branch pages are resident, up to height 5-6 if not (calc). 4 KiB | 1-2 IO (dupsort HashedStorages under the owner, on MDBX) | 1 IO, 4 KiB (bucket); 1 record read if log-structured with a per-key index | **1 IO, 4 KiB.** Directory in RAM [DISK_NODE.md 2.1 "One read per cold key"] |
| **Negative lookup** | ~0.05 IO (bloom) | 1 IO | 1 IO | 1 IO (the bucket proves absence) or 0 with an index | 0 when the record tier caches the miss or an optional filter says so; else 1 IO (the bucket is needed for the root anyway on a write) |
| **CPU per hot get** | µs class: memtable skiplist plus per-level filters plus block decode (est.); bbtree's blog gives fjall 2.47× faster gets with bbtree as its map [design/14-blogpost.md:70] | ~0.3-1 µs per B+tree descent in page-cache memory (est.) | same as B, plus trie | ~50-100 ns (one hash probe) (est.) | ~50-100 ns in the record tier (est.); a page-decode miss is ~µs, today ~28 µs/tx for ring and seen [REAL_STATE.md:3556] |
| **Write amplification per cold updated record** | Leveled, fanout 10, 4-5 levels: ~20-30× of a ~60-100 B entry, **~1.2-3 KB/update** (est.); trie nodes too if kept in the LSM (geth path scheme: ~7-8 node records per leaf) | **≥4 KiB/update** per block: a COW leaf plus its share of branch pages, no batching across blocks (est.) | B's cost on HashedStorages plus ~5-7 StoragesTrie branch rewrites per leaf, each a B+tree put; Rust import wrote 8.07× the dump [REAL_STATE.md "Current"] | In-place buckets: the same as E. Log-structured: ~80 B record × 1/(1−u) GC, ~160 B at u = 0.5 (est.) | `4096·P(1−e^(−D/P))/D` B/update (calc): 10 GiB (P = 1.69M pages): 3.1 KB at D = 1M, 0.69 KB at D = 10M; 100 GiB (P = 15.65M): 4.0 KB at D = 1M, 3.0 KB at D = 10M, **1.5 KB at D = 40M** (a 4 GB delta); plus ~40 B of logical WAL |
| **RAM for index and filters at 10 GiB** | bloom 0.20 GB + index blocks ~0.10 GB (calc) | branch pages ~0.22 GB (calc) | B's cost plus trie-table branches | per-key index 1.3-2.6 GB (8-16 B/key) if log-structured; ~0 if buckets are implicit | directory 27 MB (16 B × 1.69M pages); trie top ~0.2 GB (est.) [DISK_NODE.md 2.4]; all 6.91 GB fits |
| **RAM at 100 GiB** | bloom **2.1 GB** + index ~1.0 GB (calc) | branch pages **~2.3 GB** (calc), competing with leaves for the page cache | B's cost plus more | per-key index **13.5-26.9 GB**: **does not fit** with anything else | directory **0.25 GB**; bucket summaries **0.74 GB** measured at D = 5 [REAL_STATE.md "bloat100gf at MEM_CAP=24G"]; ~2.1 GB for a hashes-only top to depth 6 (calc) |
| **Disk bytes** | ~60-100 B/slot flat (est.), plus a trie store | 135 GB of leaves at 100 GiB for flat alone (calc); reth measured **169 B/slot** with trie at 10 GiB | 27.7 GB at 10 GiB, >449 GB at 100 GiB (measured, unfinished) | fixed 64 B records at 70% fill: **15.7 / 161.5 GB** (calc) | **6.91 / 64.09 GB** (measured disk2) |
| **Crash consistency** | WAL + memtable flush + MANIFEST; replay the WAL | COW + 2-3 meta pages, fsync per commit, no WAL; nothing to replay | as B (reth commits per block or per batch) | log is the data; checkpoint the index (FASTER CPR-style); replay the log tail | logical WAL per block, fdatasync = ack; COW merge → fsync → superblock flip → WAL truncate [STORAGE.md 3.5, DISK_NODE.md §5]; existing DST and kill tests |
| **Many readers + 1 writer** | readers pin a Version; SSTs immutable | ideal: MVCC readers, lock-free, one writer; long readers block page reuse | same | needs a concurrent hash index (epoch protection) | immutable COW pages + per-block delta layers with reader pins (disk2 has them: 109811c7, da262cc8); the record tier is single-writer shared memory with per-bucket seqlocks |
| **Where trie nodes live** | a separate keyspace (path → node), or none | separate tables | **AccountsTrie/StoragesTrie: every branch stored** (BranchNodeCompact by nibble path) | **nowhere sensible**: hashing scatters siblings, so it needs a separate trie-node store with ~1 random IO per uncached level | **none below the bucket depth**: recomputed from the bucket's leaves, which the write's read already loaded; above it, a resident top table [DISK_NODE.md 2.4] |
| **How the root is recomputed** | walk dirty paths, reading nodes (IO per uncached level) | — | sparse trie: reveal dirty paths with multiproofs (DB reads of trie nodes in parallel tasks), then rehash; nodes written back | — | per block: sort the dirty keys, group by bucket, rebuild each dirty bucket on root workers (keccak256_many, 38 ns/64 B key on AVX-512 [PERF.md:369]), then fix summaries level by level; **0 extra IO** |

Two notes on the B and C columns:
- **reth's sparse trie** is computed beside execution (the state-root task). Its cold cost is extra trie-node
  reads, maybe 1-3 per cold dirty leaf below the cached levels (est.).
- **Rust under load** reads only 416 B/tx cold on the benchmark, because the hot set is tiny
  [REAL_STATE.md cda3d973 row]. Its serial chain is ~10 µs/tx and everything else runs on other threads
  [handoff_disk2.md].

### 3.3 Why the "simplest candidate" (D) collapses into E

- **Buckets must be keyed by prefix, not by a second hash.** If the bucket index is a fresh hash of the key,
  siblings in the trie land in unrelated buckets. Every trie update then needs ~6-7 sibling hashes from
  somewhere: either a stored-node table with random IO, or the whole trie in RAM (~640M branch nodes at
  100 GiB, calc, which doesn't fit). If the bucket index is the *top bits of the hashed key*, a bucket is a
  trie subtree, and it is disk2's FS page with an implicit directory.
- **Poisson overflow forces splits.** With 40 B records (96 per page), the chance that a bucket overflows is
  3.7e-4 at 70% fill and 1.5e-2 at 80% (calc). That is ~9k overflowing buckets of 25M at 100 GiB at 70% fill.
  With fixed 64 B records it is 3.3e-3 at 70%. Overflow then means splitting some prefix ranges, which is an
  extendible-hash directory. That is disk2's page index with "strict fences" [DISK_NODE.md 2.3], at
  16 B/page (0.25 GB at 100 GiB).
- **Small owners need co-location.** An owner's slots must sit together (owner prefix, then slot hash), or
  its storage root needs one IO per slot. disk2 keys pages by `(owner, hslot)` for this reason.
- **Fixed-size records cost 1.7× the bytes, not more IOs.** 64 B against 38 B per slot means 1.7× the pages,
  so the page cache covers 1.7× fewer keys. It also halves leaves per page, which halves rehash work per dirty
  bucket. Use the compressed encoding on disk and fixed-size records in the RAM tier.
- **The log-structured write path is attractive for write amplification but has two problems:**
  - the per-key RAM index breaks the cap at 100 GiB;
  - its records scatter siblings.
  A two-level delta (an L1 sorted run on disk, merged when it reaches ~10% of P [STORAGE.md 3.2]) gets most of
  the benefit while keeping buckets sorted.

---

## 4. The recommended design in detail (E)

### 4.1 On disk

Keep the datadir v2 format, measured and DST-tested [DISK_NODE.md §2]:
- FS and FA pages sorted by hashed key, owner co-located, values zero-stripped (~36 B per slot entry);
- strict fences; a 48 B header; checksums held by the parent;
- a double superblock; `wal.v2` as a ring of logical block records.

Changes for the new design:
- **Bucket size ≈ 1 page (24-100 leaves),** not ≤512 leaves. Measured: a root of 1,800 slot writes took
  1.1 s with ~390 leaves per bucket against 0.11 s with ~24 (`TL_V2_BUCKET=32`) [REAL_STATE.md:1458-1462,
  hosted Hand, so a ratio only].
- **Depth at 100 GiB.** With 420M leaves per token, ~24 leaves per bucket needs D = 6 (16.7M buckets per
  token). Summaries at 80 B each would be ~5.4 GB for 4 tokens (calc), too much.
- **So keep summaries hashes-only at depths 5-6:** the 16 child hashes of each depth-5 node (512 B × 4 ×
  1.05M ≈ **2.1 GB**, calc). Each depth-6 bucket is then rebuilt alone, and siblings come from RAM.

### 4.2 RAM at 100 GiB under 24 GiB (est.)

| Part | Size |
|---|---|
| Directory | 0.25 GB |
| Trie top (hashes-only to depth 6) | ~2.1 GB |
| Record tier: hot records + negatives + dirty | 4 GB (~40M records at ~100 B) |
| Delta awaiting merge | 4 GB (D ≈ 40M) |
| Resident nonce ring: 3M ring + ~1M seen | ~0.3-0.4 GB |
| Leaf-hash cache for churn-hot tries: ~4M × 32 B | 0.13 GB |
| O_DIRECT page cache | ~10 GB (~16% of 64 GB) |
| WAL and staging | 0.5 GB |
| Process overhead | ~1-2 GB |
| **Total** | **~22 GB** |

**At 10 GiB:** the store is 6.91 GB, so it lives in RAM whole.

### 4.3 Read path

- **Serial thread:** record tier only, batch-probed with prefetch. A miss on the serial thread is a bug in
  prefetch, not a normal event.
- **Prefetch:** at admission or selection, derive the keys and issue misses as one io_uring batch (QD 64-256)
  into the page cache, then insert the records into the tier.
  - TIP-20 keys come from calldata: `balances[to]` is `keccak(to ‖ slot)`; also `balances[from]`, the fee
    payer's balance and the receive-policy slot.
  - The general case uses prewarm execution 16 ahead [DISK_NODE.md 3.2].
- **Latency:** a cold read is ~62 µs at QD1 [REAL_STATE.md:1196-1206]. It must never be on the serial path.

### 4.4 Write path

- **Per block:** dirty records go to the record tier and the dirty list, then a logical WAL record with one
  `fdatasync` on the syncer (disk2 M2, 9066a0d5).
- **Merge** every ~10 s or at the delta budget: COW-rewrite dirty buckets sequentially (append-allocate), fsync,
  flip the superblock, truncate the WAL.

### 4.5 Root

- **Per block:**
  1. Group the dirty keys by `(trie, bucket)`.
  2. Each root worker rebuilds its buckets from leaves already in RAM, through the record tier or page cache.
  3. Hash the top, level by level, with keccak256_many.
- **Churn-hot tries** (the nonce precompile: ~4M leaves, 3 changes per tx) keep leaf hashes in RAM, so only
  changed leaves and their paths rehash.
- **Cost of the nonce trie per 300 ms block of 30k tx:**
  - Leaf hashes kept: ~155k branch hashes (~150 ns each batched, est.) + 90k leaf hashes (38 ns) ≈ 27 ms of
    core time ≈ **0.09 cores**.
  - Every dirty bucket rebuilt from leaves (D = 4, ~61 leaves per bucket, all ~65k buckets dirty): ~4M leaf
    hashes + 0.3M branches ≈ 195 ms ≈ **0.65 cores** (calc/est.).
- **Hot user balances** (~5k dirty leaves per block in 4 token tries at 100 GiB, 24-leaf buckets): ~5 ms of
  rebuild plus ~5 ms for the paths above (est.).
- **The serial part** is only collecting the results, a few ms per block, ≤0.1 µs/tx at 30k tx per block
  (est.).

### 4.6 Concurrency in tl0

- One writer, the validator.
- Readers are forked: prewarm, admission, root workers and RPC. They read immutable COW pages, the delta layers
  through reader pins (109811c7) and the record tier through seqlocks.
- Note from the handoff: forked block-execution workers must hold reader slots and be joined before root and
  seal.

---

## 5. Per-transfer cost against the 10 µs serial budget

100k TPS gives 10 µs of serial work per tx [task brief].

| Item | Today (bench box, disk2) | Target in E |
|---|---|---|
| Main thread total | ~110-170 µs/tx [task brief]; 107.7 µs in run B [REAL_STATE.md:3540-3552] | ≤10 µs |
| Store slot reads (ring and seen) | ~28 µs/tx [REAL_STATE.md:3556] | ≤1 µs (8 record-tier probes at ~100 ns, batched; est.) |
| Root on the thread (root-ahead + root) | ~26 µs/tx [REAL_STATE.md:3556] | ≤0.5 µs (collect only; workers hash, §4.5) |
| Merge and checkpoint | off-thread already (M2) | off-thread |
| Config reads (~70 per tx) | part of execution | resident; ~70 × 20-50 ns ≈ 1.5-3.5 µs (est.). The largest remaining store cost on the serial thread: memoize per block |

---

## 6. IO budget at 100k TPS

The device reference is **~300k random 4 KiB reads/s from one process at QD64, and 348k at QD256**, measured by
io_uring on dev-georgios md RAID1 PM9A3 960 GB [REAL_STATE.md:1196-1206]. That machine doesn't count as a result
box, but it bounds the primitive. Bench boxes have Micron 3.84 TB or Samsung PM9A3 3.84 TB NVMe; their spec
class is ~1M read and ~200k write IOPS (vendor class, est.).

| Workload, state size | Cold reads per tx | Read IOPS | Device writes |
|---|---|---|---|
| txgen `tip20`, 10 or 100 GiB | first touch only: ~6k keys once ≈ 6k IOs ≈ 20 ms at QD64; then ~0 | ~0 steady (cold = warm) | WAL ~100k × 5.75 × ~40 B ≈ **23 MB/s**; merge every 10 s ≈ 75k nonce pages + 5k user pages ≈ 330 MB per 10 s ≈ **33 MB/s** (calc) |
| `tip20_existing_recipients`, **10 GiB** | 0 after a sequential preload of 6.91 GB (~2 s, est.) | 0 | merge: D = 1M per 10 s over P = 1.69M → 0.75M pages = **~300 MB/s** sequential (calc) |
| `tip20_existing_recipients`, **100 GiB** | recipient uniform over 1.68B; page cache ~16% of pages → **~0.84/tx**; ~1.7/tx if senders are random too | **84k-170k** | merge: D = 1M per 10 s over P = 15.65M → 0.97M pages ≈ 4 GB per 10 s = **~400 MB/s** (calc), sequential COW; reads for merge ~0 (pages read by the writes stay cached until merged, if the cache holds 10 s of them: 1M × 4 KiB = 4 GB, est.) |
| `tip20_random_recipients`, 100 GiB | new key: absent; a filter or negative cache saves the read, but the root needs the bucket → ~0.84/tx | ~84k | as above |

**Headroom:** the worst row uses ≤60% of the measured 300k/s and ≤20% of a 1M-IOPS drive. The binding limits
are CPU (the serial thread and hashing) and write bandwidth and endurance:
- 400 MB/s ≈ 35 TB/day (calc);
- a 3.84 TB drive at 1 DWPD for 5 years ≈ 7 PB (est.), so ~200 days of saturated random-recipient load.

Raise D/P (a bigger delta, or an L1 sorted run on disk) to cut it: at D = 40M it is 1.5 KB/update, half of
today's.

---

## 7. Top risks

1. **The serial thread, not the disk, is the limit.**
   - Anything on the serial path costs µs: a page decode, a directory search, a cold read (62 µs at QD1), a
     wait for a root, rehashing ~70 config reads.
   - Today ring and seen reads alone are 28 µs/tx.
   - The record tier and prefetch must make the serial path's hit rate effectively 100%.
2. **Root hashing scales with leaves per dirty bucket.**
   - Measured: 10× between 390 and 24 leaves per bucket (Hand ratio) [REAL_STATE.md:1458].
   - Nonce churn dirties nearly all of its trie's buckets every block.
   - It needs small buckets, a leaf-hash cache for churn-hot tries, and work on many cores. The 2.1 GB
     hashes-only top at 100 GiB is an estimate to verify.
3. **Random-access workloads at 100 GiB.** These are 0.8-1.7 cold reads per tx and ~400 MB/s of merge writes.
   Cold reads that prefetch didn't predict (contract calls whose keys aren't derivable) stall execution unless
   prewarm execution runs far enough ahead.
4. **Write amplification and SSD endurance.** It is 1.5-4 KB per cold update while D < 3P. A two-level delta
   adds read work: an L1 probe, plus a filter of 1.25 B/key for L1.
5. **The protocol's expiring-nonce cap, which no store fixes.** The 3,000,000-slot ring with a 300 s maximum
   expiry [examples/precompiles/nonce.tl:55-59] caps sustained throughput at ~10k TPS if senders use the
   maximum expiry. txgen's 10 s validity allows ~300k TPS. Before T11 it is 300,000 slots and 30 s.
6. **tl0's model.** It has no threads, so Bf-Tree's and bbtree's latch-free concurrency does not port.
   - The shared-memory record tier needs a correct single-writer protocol and eviction that never moves a
     record a reader holds (the "LRU needs record moves" problem in [DISK_NODE.md 3.1]).
   - Forked readers need reader slots and must be joined before root and seal.
7. **Crash consistency of any new layout.**
   - disk2's WAL, COW merge and superblock protocol is DST-covered (v2_dst, WAL mend 25deba2e, residual
     0b4faae4).
   - A new bucket geometry (depth-6 hashes-only top, leaf-hash cache) must be reconstructible from the pages
     plus the WAL, or recovery costs O(state).
   - Rebuilding the depth-5/6 hash top at open is ~2 GB of hashing at 100 GiB. Persist it, as disk2 persists
     its TT pages.

## 8. Commands and sources

- `git -C ~/repos/tempoxyz/tempolang worktree add ~/wt/store-structures origin/main` → 4f98d366.
- `git clone https://github.com/XiangpengHao/bbtree ~/src/bbtree` → 6b74e042. Read `design/00-init.md`,
  `01-bftree.md`, `14-blogpost.md`, `15-index-file.md` and `16-bbtree-store.md`.
- Paper: `curl -sL -o ~/src/papers/bftree.pdf https://www.vldb.org/pvldb/vol17/p3442-hao.pdf`, converted to
  text with pymupdf. The parts used are §3-5, §5.7 and §6.1-6.3.
- `python3 -I ~/engine/store_structures_calc.py`: Poisson overflow, page and bucket counts, filter, index and
  directory sizes, merge write amplification. Its sha3 timings are Python-overhead dominated and not used.
- tempo txgen presets: `~/src/tempo/contrib/bench/txgen/{helpers.nu,presets/tip20/*.yml}` @ 697ea978.
