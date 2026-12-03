# The stateful node: design

How tempoflare's witness-free stateful node (it executes every finalized
block against its own state, with no eth_getProof, prestate or diff
traces) keeps that state on Cloudflare, and which patterns from two other
systems on Durable Objects it takes. Every number names the command that
produced it or the file it comes from; (est.) marks arithmetic.

## Decisions

1. **The finalized chain is the journal.** Blocks are final, carry their
   certificate and can be fetched again, so the Chain DO's SQLite is a
   checkpoint of the state at a block, not a log. No journal table, no
   WAL of our own: a journal row per block measured +2 rows written a block
   and 1.9 to 2.2 times the commit time of plain batching (below).
2. **Batch commits from day one.** Execute up to W = 64 blocks in wasm
   memory and commit them in one transaction, each dirty row written once.
   On 600 live mainnet blocks that writes 12.70 rows a block against 37.34
   at one commit a block (-66%), and costs 890 to 1,016 us a block against
   2,303 to 2,786 us in local workerd.
3. **Reboot replays.** An evicted isolate loses at most the blocks since
   the last commit. It reads the head row and executes them again, and
   gets the same state, because the blocks are final and execution is
   deterministic.
4. **One Chain DO per chain.** Mainnet's state measured 2.52 GB of DO
   SQLite at block 49,882,120 and 3.73 GB of pages (2.39 GB of rows, 64%
   full) at 51,970,605, against a 10 GB limit, growing 31 to 66 MB a day
   (est.). No sharding, no read replicas and no R2 diff log by default.
   Each has a trigger below. The size trigger is 2 to 4 months out (est.),
   and better page fill alone would win back about 1.2 GB.
5. **Bounded everywhere.** Fixed caches in wasm memory, a dirty-set budget
   that forces a commit instead of halting, the snapshot imported in
   resumable chunks of at most one event (4 MiB), and the DST extended to
   crashes between batched commits.

## What bounds the design

| What | Number | Source |
|---|---|---|
| mainnet state, block 48,874,499 | 348,743 accounts, 9,804,804 slots, 8,890 codes; TLSNAP02 733 MB | tempolang docs/ARCHITECTURE.md |
| mainnet state, block 49,882,120 | 612,793 accounts; TLSNAP02 781 MB; about 10.0 M slots (est.: (781 MB - 612,793 x 144 B - 55 MB of codes) / 64 B, TLSNAP02's sizes per entry) | TLSNAP02 sizes from tempolang docs/STORAGE.md |
| block time | ~0.54 s, so 160,000 blocks a day, 4.8 M a month (est.) | |
| DO SQLite | 10 GB per object; 2 MB per row, string or BLOB; CPU 30 s per request by default, configurable to 5 min | Cloudflare Durable Objects limits |
| isolate memory | 128 MB | Cloudflare Workers limits |
| DO SQLite billing (paid plan) | rows written: 50 M a month included, then $1.00 per million; rows read: 25 B included, then $0.001 per million; storage: 5 GB-month included, then $0.20 per GB-month; deletes and setAlarm count as rows written | Cloudflare Durable Objects pricing |
| DO durability | a commit is acknowledged once 3 of 5 nearby followers have it; the WAL is batched to object storage every 16 MB or 10 s; 30 days of point-in-time recovery (getBookmarkForTime, onNextSessionRestoreBookmark) | Cloudflare's SQLite-in-DO design and storage API docs |
| writes coalesce | every write before the next await is one atomic batch; outgoing messages wait on the output gate until it is durable | same |
| cf store per block, synthetic 4,040 txs | 4,655 pg_get, 20,508 pg_put (3.82 MB), root 57.1 ms, commit 13.5 ms | README.md, "The state store" |
| witness store, live mainnet | 52.8 rows (18.5 KB) written and 75.7 read a block; core CPU median 32.7 ms, p99 51.5 ms a block | README.md, "What is real (state branch)" |
| host costs, local workerd | pg_put 21 us (32 B) / 83 us (4 KiB) in one transaction; raw upsert 20 us in one transactionSync, 52 us with one each; pg_get hit 9.2 us | README.md, tests/cf/bench.mjs |

## The patterns, and what tempoflare takes

Both systems were read in their code: tempoxyz/cf-k8s-control-plane (a
Kubernetes control plane on Durable Objects, Rust compiled to wasm) and
nanocodexyz/nanocode with nanocode-ts and durable-cloudflare (durable agent
sessions, one DO each).

| Pattern | Where it is | What they measured | tempoflare | Now? |
|---|---|---|---|---|
| A durable log is the source of truth; memory is rebuilt from it | control-plane: one SQLite row per LogEntry, `rows(seq, bytes)` (deploy/worker/worker.js), records `[version][tag][body][crc32c]` (crates/etcd-core/src/record.rs `Record::encode`), restore in crates/geo/src/restore.rs. nanocode: gate log `mws_gate(id = slot << 32 \| seq, body)` (crates/core/gatelog/src/sqlite.rs), records with xxh64 check (wire.rs) | gate log 2.0 rows / ~0.9 KB a turn against 16 to 31 rows / 13 to 124 KB for the turn log (nanocode-ts DECISIONS.md) | The log already exists outside the DO: the finalized, certificate-checked chain. SQLite holds only the state at the head row's block. | yes, as the model; nothing to build |
| Group commit | control-plane folds a step's records into one persist, one SQLite transaction (crates/worker-core/src/persist.rs `PersistedLog::plan`); it has no group commit across steps, and that is its measured gap: 6,065 creates/s against etcd's 22,054 locally, 13,641 against 53,477 on NVMe (bench/README.md). nanocode-ts GateShard coalesces a window of frames into one row (src/cloudflare/GateShard.ts `#drain`) | GateShard: 0.949 rows a turn at 6 agents, 0.359 at 24, append p50 25 to 34 ms | Commit every W blocks, each dirty row once (Decision 2) | **yes** |
| Recovery by replay, no duplicates | control-plane reads rows back in batches of 4,096 rows / 8 MiB (persist.rs `Restore::read_rows`). nanocode: an Effect gate is the dispatch marker; on reopen an unfinished call is `Reconciling` and resolved by its idempotency key (gatelog/src/gate.rs `Writer::new`, `dispatch`, store.rs `resolve`) | nanocode-ts crash lanes: 3,182 + 8,188 + 8,643 acknowledged gates, none lost or duplicated | Reboot reads the head row and re-executes from it. The node's effects need no keys: FETCH and BLOB_GET are reads, BLOB_PUT keys are content-addressed, a forwarded transaction is deduplicated by its hash. | **yes** (the ABI's at-most-once actions already give it) |
| WAL plus snapshots | nanocode turn log: a SNAPSHOT row when snapshot + tail > 2x the snapshot (crates/core/turnlog/src/writer.rs `SNAPSHOT_RATIO = 2`; agent one_log.rs `MAX_TAIL_ROWS = 1,024`); control-plane replaces its log with a snapshot once it is >= 16 MiB and >= 4x the last snapshot (persist.rs) | turn log reopen 137 KB / 83 rows at 200 turns, 605 KB / 69 rows at 3,200 | The flat tables are the snapshot, overwritten in place (path-keyed trie rows, upserted accounts and slots). Cloudflare's own WAL and 30-day point-in-time recovery cover disaster recovery. TLSNAP02 is only the bootstrap format. | bootstrap import yes; snapshot export no (only with replicas) |
| Compaction under pressure | control-plane compacts early at 3/4 of its 64 MiB store (crates/worker-core/src/shard.rs `COMPACTION_PRESSURE_BYTES`), at most every 10 s, and appends a Compact record instead of rewriting rows, because rewriting blocked the object about 1 s per 20,000 rows (persist.rs header) | the 1 s per 20,000 rows | Nothing grows by version. The only garbage is a destroyed account's old incarnation (its slot and trie rows), rare since SELFDESTRUCT only destroys in the creating transaction. A sweep, if ever needed, deletes at most 20,000 rows a step. The 3/4 rule becomes the sharding trigger: databaseSize >= 7.5 GB. | no; trigger only |
| Shards, one writer each | control-plane: 4 fixed shards by resource type (crates/kube-api/src/shards.rs `ShardLayout::shard_for`), each one Shard DO that assigns revisions (crates/geo/src/writer.rs) | one writer 6,065 creates/s locally | One Chain DO orders and executes every block. Sharding by trie subtree is rejected while the state fits (below). | no; trigger only |
| A replica DO per region, fed by the log | control-plane: Region DOs dial the Shard over a WebSocket, Hello with `applied`, catch up from the retained log or get a snapshot in 256 KiB chunks; at most 256 unacked messages / 4 MiB (crates/geo/src/stream.rs, snapshot.rs, lib.rs) | watch event one one-way trip after commit (FRA to NYC 40.4 ms p50); stale get at a replica 0.020 ms against 80.3 ms to the writer | Built and kept: TLDIFF01 per block (src-tl/cf/store.tl), the replica driver (drivers/cf_replica.tl: 270 B a block on mainnet, 83 ms a block applied for the synthetic chain) and the host's outbox. Off by default. | no; trigger only |
| Separate event loops | control-plane gives each role its own isolate; in one workerd process one loop saturated near 140 API calls/s (bench/k8s/README.md); its split-process run (bench/k8s/run.sh PROCESSES=split) took the namespace LIST p99 from 17.5 s to 0.25 s (reported by its authors, not in its files) | as left | The edge Worker already answers immutable reads in every PoP without the DO. If RPC ever slows the follower, RPC moves to replicas, which are separate isolates. | no; trigger only |
| Memory holds a compact index | nanocode's indexed fold keeps per message a key, length and digests, the body loaded only while a request is built (crates/backends/claude/src/agent/history.rs `Stored`); bound retained <= 1 KiB x messages + 2 MiB (docs/memory-invariant.md) | 200 MB conversation: 2,076 to 2,882 MiB of wasm memory before, 403 to 465 MiB after; 41 to 54 MiB with the later formats | The cf store's set-associative caches of fixed size (src-tl/cf/store_cfg.tl, 63.0 MiB) with misses to synchronous pg_get. | yes (exists) |
| Fixed-size chunks | nanocode content-defined chunks of 4 to 64 KiB (gatelog/src/content.rs); control-plane restore batches of 4,096 rows / 8 MiB and snapshot chunks of 256 KiB | first turn after a cold open, 8 MiB budget: 1.4 to 23.9 MiB read in 56 to 1,385 statements | TLSNAP02 import in BLOB events of at most TF_IN_CAP (4 MiB), resumable (below); RPC answers paged and capped. | **yes** |
| A byte budget that waits | nanocode `Budget::reserve`: try, evict caches, then wait; fail only if one request exceeds the whole budget (crates/core/sync/src/budget.rs) | the 24 MiB peak for a 200 MB conversation is a stated gate, not yet met (nanocode-ts DECISIONS.md) | A full dirty set forces a commit instead of halting (CS_E_DA / CS_E_SFULL today); an import chunk is sized to what the buffers can take. | **yes** |
| Deterministic simulation with crash points and canaries | control-plane: crates/sim (a crash planned for the next persisting step), crates/geo-sim (link drops, partitions, writer and replica crashes, compaction), crates/worker-sim (DO restarts, hibernation). nanocode: bin/nanocode-sim storage profiles (errors before and after commit, torn writes, lying caches) and mutations that must fail (crates/core/gatelog/src/sim.rs) | geo-sim 200 seeds by default; crash lanes as above | Extend the cf DSTs to batched commits, replay and the import cursor, with a canary per invariant (below). | **yes** |

## 1. The chain is the journal

The Chain DO's inputs are finalized blocks with their certificates, which
upstream (or any peer) serves again, and executing them is deterministic. So
the state after block N is a pure function of the state at the last commit
and blocks up to N. That is the position nanocode's and the control plane's
durable logs are in, except that this log is already durable, ordered and
replicated by the validators. What the DO must keep is only what cannot be
derived cheaply: the state at some block, and the head row naming it.

A SQLite journal of per-block diffs would make each block durable as it
executes, so a reboot would not re-execute anything. Measured, it costs more
than it saves:

    node tests/cf/stateful_bench.mjs sql    (local workerd, 600 blocks of real write sets)

| commit | us a block (run 1 / run 2) | rows written a block |
|---|---|---|
| one transaction a block (W=1) | 2,303 / 2,786 | 37.34 |
| W=8 | 1,975 / 2,428 | 22.28 |
| W=64 | 890 / 1,016 | 12.70 |
| W=512 | 547 / 635 | 7.88 |
| a journal row a block, applied every 64 (J C=64) | 1,679 / 2,278 | 14.70 |
| a journal row a block, applied every 512 (J C=512) | 1,081 / 1,298 | 9.88 |

(Run 1 was an earlier version of the script on the same blocks, which
rounded trie depths down and wrote 36.85 rows a block at W=1; run 2 and the
rows column are the committed script's. The box had other jobs running, load 1 to 6.
Local SQLite is not production's, where a commit replicates to 3 of 5
followers, but rows written are what Cloudflare bills either way.)

The journal adds exactly 2 rows a block (its insert and its delete, both
billed) and one transaction a block, to save a re-execution that is rare
(an eviction) and cheap (at most W blocks). TLDIFF01 keeps its role as the
replicas' stream, built only when replicas exist.

## 2. Sync batching

    node tests/cf/stateful_bench.mjs fetch 600   (blocks 51,973,688..51,974,287, 0.45 txs a block)
    node tests/cf/stateful_bench.mjs rows

| W (blocks a commit) | accounts | slots | trie rows | head | rows a block | rows a month (est.) | past the included 50 M (est.) |
|---|---|---|---|---|---|---|---|
| 1 | 2.82 | 4.82 | 28.70 | 1 | 37.34 | 179.2 M | $129 |
| 8 | 1.20 | 4.08 | 16.87 | 0.125 | 22.28 | 106.9 M | $57 |
| 64 | 0.46 | 3.13 | 9.10 | 0.016 | 12.70 | 61.0 M | $11 |
| 512 | 0.20 | 2.43 | 5.25 | 0.003 | 7.88 | 37.8 M | $0 |

The write sets are the prestate tracer's (accounts and slots each block
wrote) plus the EIP-2935 history slot the tracer does not show. Trie rows
are modelled: a key's branch rows are its hashed key's prefixes up to its
eth_getProof length - 1 (account proofs 6 to 8 nodes, storage proofs 1 to
8, measured for the 56 written contracts). Rows deduplicate because the same
paths are hot: the nonce precompile, the fee manager, the TIP-20 tokens and
the top of every trie. The included 50 M rows are per account and shared
with every other object, so the dollar column is an upper bound on what
W saves, not a bill.

The full-state core confirms the model with real rows: with every pg_put
and pg_del buffered per key in wasm memory and written once at the commit
(src-tl/cf/pg_defer.tl: 8,192 slots and 3 MiB of values, a flush due at a
quarter full), 400 mainnet blocks 51,981,781..51,982,180 wrote 45.1 rows a
block committing every block, 26.7 every 8 and 14.3 every 64, and its CPU
was 25.2 ms a block at one block a commit and 22.2 ms at 64.

The rule, for the core (src-tl/cf/store.tl and the step machine):

- **Commit when** W = 64 blocks have executed since the last commit, or the
  dirty set reaches half of its pinned limits (CS_DA accounts, CS_DS slots,
  the trie cache's pinned rows: the same half snap_import.tl uses), or 30 s
  of wall time have passed, whichever comes first. At 0.54 s a block, 64
  blocks are 34.6 s of chain; a reboot re-executes at most that, about 2.1 s
  of CPU at the witness core's 32.7 ms median a block (est.).
- **Write each row once.** cs_commit today writes every changed trie row
  through at each block's root (`cs_upd`, `cs_row_write`), so k blocks in
  one step write k blocks' rows, billed per statement. Keep changed rows
  pinned and dirty in the caches across the window's blocks (roots are still
  computed and checked per block) and put them once at the commit. That is
  the W=1 to W=64 drop above.
- **Hold dirty state across steps.** The ABI allows it: a step that writes
  nothing needs no pg_sync and memory survives between steps of one
  isolate. At the tip a poll brings 1 to 2 blocks, so commits must not
  follow steps.
- **RPC reads the executed head, not the committed one.** Serving state
  from uncommitted blocks is safe because a reboot recomputes exactly that
  state; the only visible effect of an eviction is eth_blockNumber stepping
  back by at most W blocks until the replay (seconds) catches up.

## 3. Replay on reboot

tf_init starts from the pages alone (README, "The ABI in detail"), and the
core already re-issues what it waits for on TICK. With batching, a reboot:
reads M `head` (state root, block, next incarnation), sets the follower's
next height to block + 1, fetches the window and executes it, checking every
root against the headers as always. Nothing else is persisted: no fetch
state, no partial window. The control plane's restore does the same with
its log rows; nanocode needs dispatch markers and idempotency keys only
because its tools have outside effects, which a follower has none of.

## 4. One Chain DO, and when to shard

DO SQLite bytes a row (databaseSize grown by 100,000 rows; `node
tests/cf/stateful_bench.mjs sql`, and an earlier run of the same worker
with 800,000 slot rows):

| row | key + value | bytes a row |
|---|---|---|
| slot (S) | 68 + 32 B | 120.6 to 121.7 B |
| slot (S), short value | 68 + 8 B | 92.2 to 95.1 B |
| account (A) | 32 + 152 B | 217.8 B |
| trie row (N) | 40 + 364 B (the synthetic chain's average row) | 496.0 B |

A hex Patricia trie of n random keys has 0.32 to 0.38 branch rows per key
(simulated with sha256 keys: 0.383 at 10,000, 0.374 at 100,000, 0.322 at
612,793). Mainnet at 49,882,120 is then (est.):

| table | rows | bytes |
|---|---|---|
| A | 612,793 | 133 MB |
| S | ~10.0 M | 0.92 to 1.22 GB |
| N | 3.4 to 4.0 M | 1.69 to 2.0 GB (if mainnet's rows average 364 B like the synthetic chain's) |
| C | 8,890+ codes | ~55 MB |
| total | | **2.8 to 3.4 GB of 10 GB**, 3.6 to 4.4 times the TLSNAP02 |

**Measured since** (the full-state core with the write-back layer
src-tl/cf/pg_defer.tl, importing TLSNAP02 in resumable 4 MiB steps in
local workerd): the 49,882,120 snapshot imported to 2,524,491,776 B of DO
SQLite in 14.7 M rows (172 B a row on average, 3.2 times the TLSNAP02),
under the estimate above, which assumed the synthetic chain's 364 B trie
rows. The import survived a restart of the machine in the middle (it
resumed at byte 360,709,026 and the root matched).

The 51,970,605 snapshot plus about 11,000 followed blocks, imported through
the wasm core into node:sqlite with the host's schema, came to 911,351
pages of 4,096 B (3.73 GB) with no free pages, holding 2.39 GB of keys
and values in 16.5 M rows, so the pages are about 64% full:

| table | rows | key + value bytes |
|---|---|---|
| A | 365,175 | 67.2 MB |
| S | 11,911,422 | 993.4 MB |
| C | 9,284 | 57.4 MB |
| N | 4,230,092 | 1,268.6 MB (53% of the bytes) |

The 2.52 to 3.73 GB difference is mostly a bigger state (365,139 accounts
and 11,909,768 slots in that snapshot against 354,784 and 10,531,181, about
1.8 M more rows) and the fill of the B-trees (the 2.52 GB was workerd's,
loaded differently), not the 11,000 followed blocks, which added about
1,654 slot rows and 36 accounts.

Growth, two ways (est.): following 400 current blocks on a copy of that
file grew it 40 pages (164 KB, about 410 B a block, 38 pages committing
every 64 blocks), which is about 66 MB a day at 160,000 blocks a day,
including destroyed incarnations' trie rows that are never deleted. The
snapshots' 1.8 M more rows over 2,088,485 blocks (about 13 days), at the
file's 226 B of pages a row, is about 31 MB a day. From 3.73 GB, 7.5 GB (3/4
of the limit, the control plane's pressure point) is then 57 to 122 days
away and 10 GB 95 to 202 days (est., linear). The trigger is the measured
databaseSize, not this estimate.

**Why not shard by trie subtree now.** With shard DOs owning subtrees and
the Chain DO ordering blocks, every cache miss during execution becomes a
round trip to another object. pg_get is synchronous because the DO's SQLite
is in the same thread; another object is only reachable with an await, and
the EVM cannot suspend mid-transaction, so execution would have to learn its
reads in advance: a witness again, which this node exists to remove. In
numbers: the witness store read 75.7 rows a block on live mainnet, and the
synthetic chain's 4,040-transaction blocks 4,655; at L ms a sequential
round trip that is 75.7 L and 4,655 L ms a block against a 540 ms block, so
the heavy block misses the chain for any L above 0.116 ms (arithmetic). A
single object also keeps the block's commit atomic for free.

**Trigger.** databaseSize (ctx.storage.sql.databaseSize, which the host
should report in tf_status) at 7.5 GB, or projected to reach it within 8
weeks; at 66 MB a day the projection is at that line now, so report
databaseSize and freelist_count from now on. Then, in order: fill the
pages (import in key order, or rebuild a table now and then in bounded
steps: at the workerd load's fill the 2.39 GB of rows would take about
2.5 GB instead of 3.73, est.), delete dead incarnations in batches of at
most 20,000 rows a step, shrink the N table (53% of the bytes: rows that
embed only child hashes and not leaf keys, fewer levels stored), and only
then shard, with the Chain DO keeping the hot set and prefetching
each block's cold keys from shards before executing it.

## 5. Replicas, R2 and separate isolates

The edge Worker answers immutable reads (blocks and receipts by number or
hash) in every PoP from R2 and the cache without waking the Chain DO. State
reads (eth_getBalance, eth_call) go to the Chain DO, which spends about 6%
of one thread on following (32.7 ms a 540 ms block, est. from the witness
core) and the rest on RPC.

**Off by default:** Replica DOs, the host's tf_outbox and its R2 shipping
(every writing step appends a TFD1 record: 2 billed rows a step and an R2
put a batch, consumed by nobody without replicas), and snapshot export.

**Trigger for replicas:** sustained state RPC above about half of
Cloudflare's documented soft limit of about 1,000 requests a second per
object; or the
follower's lag_ms p99 rising with RPC load (RPC starving the follower: the
control plane's single event loop saturated at 140 calls/s); or a region
needing state reads faster than a round trip to the Chain DO's location.
Then turn on the outbox, export a TLSNAP02 to R2 in parts, and boot one
Replica DO per region from it plus the TLDIFF01 tail, as the control
plane's Region DOs resume from `applied` or take a snapshot. The pieces are
built (drivers/cf_replica.tl, the host's Replica class).

**R2** is needed once now: as the source of the bootstrap TLSNAP02 (or any
URL that serves byte ranges). Disaster recovery is Cloudflare's 30-day
point-in-time recovery of the DO's SQLite.

## 6. Bounded memory and streaming

- **Caches, not maps.** The store's caches are fixed (63.0 MiB by default,
  store_cfg.tl); everything else is a miss to synchronous SQLite. This is
  nanocode's compact index: the bytes live in rows, memory holds what the
  next block needs.
- **A dirty-set budget that commits.** The pinned limits that halt today
  (CS_E_DA, CS_E_SFULL, the journal's CS_E_JR) become, at half, a commit
  point; a single block over the whole budget is still a halt (nanocode's
  TooLarge: one reservation larger than the budget).
- **Resumable chunked import.** Bootstrapping from a 781 MB TLSNAP02: each
  alarm step takes one BLOB event (at most 4 MiB), feeds cfi_feed, upserts
  the rows, and writes the import cursor (object key, byte offset, rows,
  the importer's running state) in the same transaction. A reboot resumes at
  the cursor and re-issues the BLOB_GET on TICK; rows are upserts, so a
  repeated chunk is harmless. The header root is checked at the end and the
  head row written with the last chunk. Mainnet is about 15 M rows (est.,
  from the table above); measured local import rates were 27.5 to 32 us a
  row on a quiet box (S and N rows, 10,000 a transaction) and up to 109 us
  under load, so about 7 to 27 minutes of CPU in steps of a few seconds
  (est.); 15 M rows written once are within a month's included 50 M.
- **Bounded answers.** Like the control plane's 64 MiB call cap and 500-key
  list pages: eth_getLogs with a block-range and byte cap; watches, when
  they come, over hibernatable WebSockets in frames of at most 256 KiB
  (nanocode-ts measured 0.1525 billed requests a turn over WebSockets
  against 2.05 over RPC).

## 7. Deterministic simulation

The cf store DST already crashes in the middle of a commit and after n
device writes (tests/cf_store/run.sh), and the host DST loses actions,
duplicates events and reboots (tests/cf/run.sh). For this design, add, each
with a canary that must fail:

- **Crash between batched commits.** Evict at any step of a W-block window;
  the replayed roots must equal the uninterrupted run's, and the head row
  must never be ahead of the rows. Canaries: commit the head row before the
  flat rows; keep the window's progress only in memory and skip the replay.
- **Write-once commit.** Rows written per window equal the distinct rows
  changed; canary: write through per block.
- **Import cursor.** Crash after every chunk and in the middle of one; the
  final root equals the snapshot's. Canaries: cursor committed in a
  different transaction from its rows; a repeated chunk counted twice.
- **RPC monotonic across commits.** A read never sees a block the follower
  has not executed; after a reboot the head steps back at most W blocks.

This is the control plane's crash-at-the-next-persisting-step plan and
nanocode-sim's mutations, on the world seams the cf DSTs already use.

## 8. State history and when it needs more objects

Measured on this branch (README.md, "State history and the full
JSON-RPC"): keeping every block's RPC record and every account and slot
change grows the database 4.78 KB a block (3.39 KB without them, on the
same 400 mainnet blocks; live 4.78 KB a block from databaseSize), and
writes 21.3 rows a block against 16.2. At about 160,000 blocks a day that
is 0.77 GB a day (est.), so one object holds about 8 days of history next
to the 3.8 GB of state (est.).

The history is laid out to move whole: a key's changes are packed one row
per commit window, and a read needs only "the first change after block B",
an ordered seek. The next step, at databaseSize 7.5 GB (the trigger in
section 4):

- **Archive objects by block range.** Closed ranges (say 1 M blocks, about 6
  days) of table 7 (blocks), 9 and 10 (history) and 11 (hash index) move to
  an Archive DO named by the range, in bounded steps of at most 20,000 rows,
  deleted here after the archive acknowledged them. History rows carry the
  range in their key (epoch | key | first block) so a range is one key
  interval.
- **Reads stay synchronous inside the core.** A request at block B whose
  answer may need an archived range runs as now; a read the local pages
  cannot answer returns "missing (range, table, key)" and the step's answer
  is discarded; the host fetches those rows from the archive (one batched
  call per round), keeps them in a per-request map that pg_get and pg_seek
  consult, and runs the step again. RPC steps write nothing, so a re-run is
  free of side effects; the block path never needs an archive (it reads
  only the head's state).
- **Traces** need the same split for memory, not bytes: a replica object fed
  by the diff log, running a tracing build of the core over the same
  history.

## What is not measured

Production: none of the numbers ran on Cloudflare. The mainnet write sets
are 600 quiet blocks (0.45 transactions a block); a busier chain writes
more rows a block and deduplicates differently. The SQLite sizes are local
workerd's databaseSize, not production's. The replay estimate uses the
witness core's 32.7 ms a block; the full-state core measured 22.2 to 25.2 ms.
DO-to-DO round-trip latency was not measured (local workerd runs every
object in one process).
