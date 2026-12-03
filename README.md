# tempoflare

A Tempo node native to Cloudflare. It is tempolang, the same checked tl0
node, compiled by the same self-hosted compiler to a new target,
WebAssembly. A thin host runs it in Workers and Durable Objects, with R2 for
blocks and snapshots.

tempoflare copies no tempolang code. tempolang is a git submodule
(`tempolang/`, pinned), and its own compiler builds its own node for the
wasm target. The wasm target itself (tl0c/wasm.tl, the module writer,
TL_WASM sizes, @import/@export and the follower's embedder hooks
STATE_FILES, SNAP_FILES and RPC_STATE_FILES) lives upstream in tempolang
([tempoxyz/tempolang#952](https://github.com/tempoxyz/tempolang/pull/952), merged).
This repository holds only what is Cloudflare's:

| Path | What |
|---|---|
| `tempolang/` | the submodule: compiler, seed, node, EVM, crypto, the wasm target and its gates (tests/wasm) |
| `src-tl/cf/` | the node's Cloudflare world: the host ABI as a tl0 `world`, the toy step machine, the host DST, and the state store over the host's pages |
| `src-tl/drivers/cf_*.tl`, `src-tl/tests/cf_dst.*` | the store's DST and replica drivers, the host DST's build list |
| `host/` | `worker.js`, the only JavaScript, importing nothing but `cloudflare:workers`, `cloudflare:sockets` (the Peer DO's outbound TCP) and the two tl0 modules, and `wrangler.toml` |
| `docs/P2P.md` | blocks and certificates from Tempo's p2p network: the Peer DO running tempolang's p2p_fetch, what Cloudflare allows, what was measured |
| `tests/cf/`, `tests/cf_store/` | the host and store gates, the workerd end-to-end and bench |
| `scripts/tree.sh` | lays tempoflare's files over tempolang's as symlinks in target/tree, so tempolang's scripts and build lists run unchanged |
| `scripts/test.sh` | every gate in that tree (`E2E=1` adds the workerd end-to-end) |

    git clone --recursive https://github.com/gakonst/tempoflare
    sh scripts/test.sh

## Rules (tempolang's, unchanged)

- **Zero dependencies.** tl0 source, the committed seed compiler and one
  hand-written worker.js. No npm packages at runtime, no Rust, no wabt and no
  binaryen. wrangler is only a dev tool, used to run workerd locally and to
  deploy.
- **One source, three executions.** The interpreter is the spec. x86-64 ELF
  and wasm are both compiled from the same source and tested against it and
  against each other, on the same seeds.
- **Deterministic simulation.** Time, I/O and randomness go only through
  `world` seams (tl0c/det.tl). The Cloudflare host is one more world and
  `world/sim.tl` is another, so the DST and VOPR cover the node as it runs on
  Cloudflare.
- **TigerStyle and static allocation.** Every table, cache and buffer is
  sized at build time from a config. The wasm memory is declared at its final
  size and never grows. Every loop has fuel. Limits are explicit and
  asserted.
- **Checked by default.** The `@total`, units, session and slot checks run
  on the wasm build exactly as on the x86 build. They are source checks, so
  the target doesn't change them.
- **Straight to main.** Every change lands on main once its tests pass.

## Architecture

```mermaid
flowchart TB
    c["wallets, apps, indexers"] -->|"HTTPS JSON-RPC"| e
    subgraph pop["every Cloudflare PoP"]
        e["Edge Worker<br/>(tl0 wasm: rpc parse,<br/>immutable reads)"]
    end
    e -->|"blocks, receipts, txs by hash"| r2[("R2<br/>blocks, receipts,<br/>state diffs, snapshots")]
    e -->|"state reads, eth_call"| rep["Replica DO per region<br/>(tl0 wasm, read mode,<br/>SQLite pages)"]
    e -->|"eth_sendRawTransaction"| up["Tempo validators"]
    chain["Chain DO: the single writer<br/>(tl0 wasm follower: verify certificate,<br/>execute, check roots, commit)"]
    up -->|"finalized blocks + certificates<br/>(fetch now, outbound TCP devp2p / tempo/1 next)"| chain
    chain -->|"pages (sync SQLite)"| sql[("Chain DO SQLite")]
    chain -->|"block, receipts, diff"| r2
    r2 -->|"diff log, snapshot"| rep
```

- **Chain DO** (one instance, the single writer): an alarm drives the
  follower. Each step takes finalized blocks and their certificates, verifies
  the certificates (BLS, as tempolang's tempo/1 follower does), executes the
  blocks with tempolang's EVM and Tempo precompiles, checks the state root,
  receipts root, bloom and gas, then commits. State lives in the DO's SQLite
  as pages behind a fixed-size cache in wasm memory. That keeps it within
  the isolate's 128 MB, while mainnet's state is 733 MB as a TLSNAP02 stream
  at block 48,874,499 (docs/STORAGE.md).
- **R2** holds what is immutable: blocks, receipts, per-block state diffs
  and periodic snapshots.
- **Replica DOs** (one per region) boot from a snapshot, tail the diff log
  and answer state reads and eth_call near the caller.
- **Edge Worker** (every PoP) is the ingress. It parses JSON-RPC in wasm,
  serves immutable reads from R2 and the cache, routes state reads to the
  nearest replica and forwards transactions to validators.

The node starts as a follower. A Durable Object can't accept inbound TCP,
but it can dial out, so following over devp2p eth/68 and tempo/1
(tempolang's p2p follower) comes after the RPC fetch path.

## The host ABI

The core is a step machine: the host hands it one event and it returns
actions. Anything that can't be synchronous (fetch, R2 reads) is an event in
and an action out. DO SQLite is synchronous and co-located, so page reads
and writes are direct imports, the same split as the disk node's device.
Every value is i64, and addresses point into the module's one linear memory
(wasm32, so addresses are wrapped).

Exports:

| Export | Meaning |
|---|---|
| `memory` | the linear memory, declared at its final size (no `memory.grow`) |
| `tf_init(cfg, len) -> i64` | once per isolate, after the host writes the config at `tf_in()` |
| `tf_in() -> i64` | the address of the static input buffer (`TF_IN_CAP` bytes) the host writes an event into |
| `tf_step(kind, len) -> i64` | runs one event of `len` bytes at `tf_in()` and returns the byte length of the actions |
| `tf_out() -> i64` | the address of the action records the step wrote |

Imports (module `tf`):

| Import | Meaning |
|---|---|
| `log(ptr, len)` | a debug line |
| `now() -> i64` | ns on the host's clock (world `clock`; DST replaces it) |
| `rand(ptr, len)` | random bytes (world `rand`) |
| `pg_get(table, kptr, klen, vptr, vcap) -> i64` | reads a value from the DO's SQLite synchronously: its length, or -1 if absent |
| `pg_put(table, kptr, klen, vptr, vlen)` | writes it, inside the step's transaction |
| `pg_del(table, kptr, klen)` | deletes it |
| `pg_sync() -> i64` | commits the step's writes (the `transactionSync` boundary) |
| `halt(code)` | a fatal stop: the host logs it and drops the isolate |

Events (`kind`): 1 `TICK` (alarm), 2 `FETCHED` (the response to an
earlier `FETCH`), 3 `BLOB` (the bytes of an earlier `BLOB_GET`), 4 `RPC`
(a JSON-RPC request body). Action records are `[u32 kind][u32 len][bytes]`:
1 `FETCH(url NUL body)`, 2 `BLOB_PUT(key NUL bytes)`, 3 `BLOB_GET(key)`,
4 `REPLY(bytes)`, 5 `ALARM(u64 ns)`.

### The ABI in detail (host branch)

Everything below refines the tables above without changing them; the
`src-tl/cf/abi.tl` constants and `host/worker.js` constants are the same
numbers, and `tests/cf/run.sh` checks that they are.

- **Byte order.** Every u32 and u64 inside an event or action is
  little-endian (wasm's own order).
- **Limits.** `TF_IN_CAP` = 4,194,304 bytes (one event), `TF_OUT_CAP` =
  4,194,304 bytes (one step's actions), `TF_TABLES` = 16 (a table id is
  0..15), `TF_KEY_CAP` = 1,024 bytes, `TF_VAL_CAP` = 1,048,576 bytes (DO
  SQLite takes 2 MB a row), `TF_URL_CAP` = 2,048 bytes. The host checks each
  one and a breach traps the step (rolled back, see below).
- **Event payloads** (the `len` bytes at `tf_in()`):
  - 1 `TICK`: 8 bytes, the host's clock in ns when the alarm ran.
  - 2 `FETCHED`: `[u32 status][u32 ulen][url][body]`. status is the HTTP
    status, 0 for a network error or timeout, 1 when the body is over
    `TF_IN_CAP` (body empty). The url is the one of the `FETCH` it answers,
    byte for byte, so the core can match it.
  - 3 `BLOB`: `[u32 found][u32 klen][key][bytes]`: found 1 present, 0
    absent, 2 over `TF_IN_CAP` (bytes empty).
  - 4 `RPC`: one JSON-RPC request body, as the client sent it.
- **Actions.** Records `[u32 kind][u32 len][bytes]`, packed with no padding,
  `tf_step` returns their total length (at most `TF_OUT_CAP`). `FETCH`'s
  bytes are `url NUL body`: an empty body is a GET, any other a POST with
  content-type application/json. `ALARM` is 8 bytes, an absolute time in ns
  on `now()`'s clock; the last `ALARM` of a step wins (a DO has one alarm).
  `REPLY` answers the `RPC` event of the same step; a step with no `RPC`
  event ignores it, and an `RPC` step with no `REPLY` gets HTTP 500.
- **pg_get** copies min(len, vcap) bytes and returns the full length, so a
  caller sees a short buffer as `ret > vcap`. -1 (u64 max, abi.tl's
  `TF_NONE`) is absent.
- **Results.** Every import returns an i64 (0 where the table gives none),
  since a tl0 function always returns u64; the core may ignore it.
- **pg_sync** twice in a step traps. A step that wrote nothing needs none
  (its actions run). `tf_init` sets every global, so a reboot (fresh
  instance, or on x86 the sim calling it again on the same memory) starts
  from the pages alone. `TF_ACTIONS_MAX` = 4,096 records a step and
  `TF_FETCH_MAX` = 16 fetches in flight are in abi.tl too.
- **Transactions.** The host runs each `tf_step` inside
  `ctx.storage.transactionSync`. `pg_sync` is the commit point: after it the
  step may not write (`pg_put`/`pg_del` after `pg_sync` trap). A step that
  wrote and returned without `pg_sync`, trapped, called `halt`, broke a
  limit or returned an action length over `TF_OUT_CAP` is rolled back: none
  of its writes land and **none of its actions run**. Actions run only after
  the transaction committed, in record order.
- **Actions are at most once.** An isolate can be evicted after a commit and
  before or during its actions, so a `FETCH`, `BLOB_PUT` or `ALARM` may
  never happen. The core keeps what it is waiting for in its pages and
  re-issues it on `TICK`; the host keeps an alarm armed (it re-arms
  `TF_ALARM_FLOOR_MS` = 1,000 ms ahead when a step leaves none), so a TICK
  always comes. `FETCHED` and `BLOB` events can therefore arrive twice (a
  re-issued fetch whose first answer also lands), in any order, or never; the
  core must make each one idempotent. The host never retries a step, never
  merges events and runs one step at a time.
- **R2 is eventually visible to the core.** A `BLOB_GET` right after a
  `BLOB_PUT` of the same key may answer found 0 (R2 is strongly consistent
  today, but the sim models a lag so the core never relies on it).
- **The diff log is the host's.** Every committed step that wrote also
  appends one diff record to the DO's `tf_outbox` table in the same
  transaction (seq = the step's commit number, kept in `tf_meta`). A record
  is `TFD1`, u64 seq, u32 length of what follows, then per write `[u8 op:
  1 put, 2 del][u32 table][u32 klen][key][u32 vlen][val]` (vlen 0 and no
  val for a delete); one step's record is at most `TF_DIFF_CAP` = 64 MiB.
  The host ships the outbox in batches: R2 object `diff/<first seq, 16 hex
  digits>` holds the whole records first..end (about `TF_SHIP_BATCH` = 4 MiB,
  steps coalesce for `TF_SHIP_DELAY_MS` = 50 ms), and the rows are deleted
  once R2 acknowledged it, so an eviction delays a diff but never loses one.
  The batch's end is written to `tf_meta` before the put, so a re-ship after
  an eviction writes the same object byte for byte and the next batch always
  starts at end + 1: a replica reads `diff/<applied + 1>` and never sees a
  gap. (One object per step cost 478 µs a step in workerd's local R2 against
  157 µs batched, and R2 bills per operation.)
- **Snapshots.** `snap/<seq>/<part>` are TFD1 records of puts (seq = the
  snapshot's seq, parts of about 8 MiB), `snap/latest` is `{"seq", "parts"}`.
  A Replica DO boots from them once, then applies `diff/<seq + 1>` onward,
  each batch in one transaction with its applied seq. The Chain DO builds a
  snapshot in memory (at most `TF_SNAP_MAX` = 64 MiB), so mainnet's needs a
  streamed one.
- **Immutable reads at the edge.** The edge answers a JSON-RPC request from
  R2 key `rpc/<method>/<params as JSON.stringify>` when it exists, without
  waking a DO: the object holds the `result` value's JSON and the edge wraps
  it with the request's id. The core writes those keys with `BLOB_PUT` for
  what can never change (a finalized block by number, a receipt by hash).
  `GET /blob/<key>` serves any R2 object with an immutable cache header.
- **The memory (an addition).** A core may export `memory` (the table above)
  or, preferably, import it as `tf.memory` (a memory import with min == max
  pages). Then the host allocates it once per DO at `TF_MEMORY_PAGES` and,
  when a rollback drops the instance, zeroes it and instantiates the module
  into it again. With an exported memory the reboot allocates a second one
  while the first waits for GC: the workerd process went 242 to 344 MiB for
  a 100 MiB core, against 238 to 240 MiB imported (`node tests/cf/bench.mjs`),
  and the isolate's limit is 128 MB.
- **A replica's cache.** A Replica DO applies diffs to its SQLite pages
  behind the core's back, so it reboots the instance after applying any
  (the core's page cache starts cold). A future event (`PAGES`, the keys a
  diff changed) would let the core invalidate only those.
- **Config.** `tf_init` gets the bytes of the `TF_CONFIG` variable
  (`key=value` lines) at `tf_in()`; it returns 0, or the host halts.
  A replica runs the same module with `role=replica`; its `pg_put` and
  `pg_del` trap.
- **The module.** Workers refuse to compile wasm from bytes at run time, so
  worker.js imports the core as `./core.wasm` (a CompiledWasm module rule):
  the only imports are `cloudflare:workers` and the core itself.
- **Host-only limits** (worker.js): `TF_FETCH_MAX` = 16 fetches in flight
  per DO (more are dropped, which at most once allows), `TF_FETCH_TIMEOUT_MS`
  = 30,000 (then status 0), `TF_ACTIONS_MAX` = 4,096 records a step, an
  alarm keeps the object alive for its actions' events until the next alarm
  is due (at most `TF_ALARM_BUDGET_MS` = 20,000), `TF_TAIL_MAX` = 256 diff
  batches per replica read, `TF_SHIP_MAX` = 256 batches per ship.
## The state store (store branch)

`STATE_FILES=cf` (node/sources.sh) is the node's state on the Durable
Object's SQLite: `src-tl/cf/store.tl` (prefix `cs_`) over the four
`pg_*` imports, sized by `src-tl/cf/store_cfg.tl`. It is datadir v2's
split (docs/DISK_NODE.md, docs/engine/disk3.md) on a transactional
key-value device: the device commits a step's writes at once, so there is
no WAL, superblock or page checksum; what stays is flat tables, which
execution reads in one get, and a trie kept only for the incremental root.

| table | key | value |
|---|---|---|
| 1 A | keccak(addr) | nonce, balance, code hash, TIP-1108 commitment, storage root, incarnation, nonzero slots (152 B) |
| 2 S | keccak(addr), incarnation (4 B), keccak(slot) | the value without leading zeros |
| 3 C | code hash | code |
| 4 N | trie id (keccak(addr) and incarnation, or zeros for the account trie), path length, packed path | a branch row: its extension, its own reference, per child its kind and reference (a leaf child its whole key too); a one-leaf trie's root is a leaf row |
| 5 M | `head` | state root, block number, next incarnation |

- **Destroys are O(1).** An account gets a fresh incarnation (a global
  counter) whenever it is created, so its old slots and trie rows are never
  read again (they stay as garbage). The nonzero-slot count makes
  `has_storage` exact without a scan, and a slot read of an account without
  storage costs no device read.
- **A block.** Reads go to set-associative caches of fixed size (accounts,
  slots, trie rows, code), a miss to `pg_get`. Writes go to the cache
  entries, pinned until the commit, undone by a journal (`state_checkpoint`
  / `state_revert`, one record per entry per checkpoint). `state_root`
  sorts the block's slots by account and hashed slot and its accounts by
  hashed address and walks each trie once with all its changes (`cs_upd`):
  only rows on changed paths are read, every changed row is written through
  (`pg_put`, inside the step's transaction, skipped when unchanged). The
  commit writes the flat rows, then the head row, then `pg_sync` (or leaves
  the one sync of a step to the step machine: `cs_nosync`). An abort after
  the root rewrites the tries with the committed values, so their rows are
  the committed ones again (the root is asserted to be the head's).
- **Memory.** 66,047,040 B of static arrays by default (`cs_mem_bytes`,
  printed by the DST's `mem=` line): accounts 32,768 x 240 B, slots
  131,072 x 128 B, trie rows 16,384 x 1,240 B, 128 codes of 32 KiB and one
  of 1 MiB, a 6 MiB journal, a 4 MiB block-diff buffer. Limits are explicit
  and halt: 16,384 accounts and 65,536 slots written per block, a 32-way set
  full of pinned entries.
- **Snapshots.** `src-tl/cf/snap_import.tl` loads a TLSNAP02 (node/snap.tl's
  format) pushed in chunks of any size (`cfi_feed`: R2's BLOB events on
  Cloudflare, a file on x86), committing in blocks of half the pinned
  limits, and checks the header's root.
- **The state diff** (TLDIFF01, cf/store.tl's last section): per commit the
  accounts the block wrote (exists, wiped, fields), its slots with their
  preimages, its new codes, the parent root and the root; what the Chain DO
  writes to R2 for the replicas, which apply it with `cs_diff_apply` and
  check the root.
- **Device seam.** On x86 `src-tl/cf/pg_sim.tl` is the device: a log and an
  index, in memory or in a file (`TL_CF_DEV=<file>`), a crash cutting it
  back to the last `pg_sync` and a fault mode in which it dies after n
  writes. Only it and the x86 glue (`cf/state_cf.tl`, `cf/snap_cf.tl`)
  touch files; `cf/store.tl` and `cf/snap_import.tl` call nothing but the
  `pg_*` imports and keccak.

ABI notes (no change to the table above): the store uses tables 1..5, keys
of at most 69 bytes, values up to 1 MiB (code) and rows up to 1,160 B. A
`pg_get` whose value is longer than `vcap` returns the full length (the
store then reads it again into a larger buffer), whether or not it copied a
prefix.

## The follower core (core branch)

`target/cf/follow.wasm` (`sh scripts/cf-follow-core.sh`) is the Chain
DO's core: tempolang's stateless witness follower (drivers/node_follow.tl
with node/witness.tl, the same files scripts/node-follow/build.sh links for
x86, without the JSON-RPC) behind the host ABI's step machine. It keeps no
state but a commit record, so it needs no state store, R2 or replicas.

- **Files.** `src-tl/cf/follow.tl` (the follower's line feed and its
  syscalls), `json.tl` (a zero-copy JSON scanner over `tf_inb`),
  `plan.tl` (the fetch planner), `step.tl` (`tf_init` / `tf_step`),
  `follow_wasm.tl` (the imports), `norpc.tl` (what the follower calls of
  the RPC). `scripts/cf-tlc.sh` turns tempolang's own build list into the
  core's.
- **A window.** Up to 8 finalized blocks, in batched JSON-RPC POSTs to
  `rpc=`, each FETCH's url tagged `#<boot>.<phase>.<i>` so a stale,
  repeated or out-of-order FETCHED is dropped: (1) head: the finalized head,
  the parent header, per block its header, raw block, prestate and diff
  traces and `consensus_getFinalization` (the epoch's boundary block once
  per boot for the identity); (2) proofs: `eth_getProof` at N - 1 of what
  the traces read and write, 50 a POST; (3) fix: each block's state root
  dry-run, and for a branch the block collapses, the deleted key's proof at
  N (a leaf or extension sibling rebuilt from it; a branch sibling needs
  only its hash, which an extension in that proof names: node/witness.tl
  `wt_bh`), the grinder only past both. Then every block goes through the
  follower (BLS certificate, execution, state root, receipts root, bloom,
  gas), and one `pg_put` + `pg_sync` commits the window: next height,
  counters, last hash and the follower's parent, so a boot links its first
  block to the committed head. Caught up, the next head poll waits
  `poll_ms=` (default 1000).
- **Upstream limits** (rpc.tempo.xyz, measured): 100 calls a POST;
  `eth_getProof`, `debug_getRawBlock` and `debug_traceBlockByNumber` cost
  4 rate units each against a burst of 240, so a POST of more than 60 of
  them is refused for good ("more than the limit's burst"): the core splits
  such a fetch, as one over `TF_IN_CAP`, and backs off other 429s and 5xx
  from 1 s doubling to 32 s.
- **Memory.** 100 MiB declared (min = max), a 40 MiB arena; at peak over
  300 live blocks 4.6 MiB of heap and 3.2 MiB of arena are left, and
  neither grows block over block (450 blocks on one instance). tempolang
  sizes its big buffers for wasm-tf builds (`X - TL_WASM_TF * (X - Y)`).
  `CF_MEM_MIB=96 CF_ARENA_MIB=38` still fits, with under 1 MiB of arena.
- **`tf_status`** (RPC): height, hash, ok, bad, err (fetches retried),
  fin_ok, fin_desc, blocks, txs, import_us, next, finalized, wcap, last_txs,
  lag_ms (the last block's timestamp to its import), store_peak (the window
  store's peak bytes), bad_fields (per verdict field, hdr through fin, the
  blocks whose value was not ok), bad_last (the last 8 bad blocks, newest
  first, each {"n": number, "f": "state=na fin=bad"}: its fields that were
  not ok; src-tl/cf/badring.tl, kept in the commit record, gate
  tests/cf/bad_ring.sh), last (its blk line).
  `eth_blockNumber` answers the height.

    sh scripts/cf-follow-core.sh                      # target/cf/follow.wasm
    sh tests/cf/follow_replay.sh                      # offline: a recorded window, restarts, dups, reordering
    node tests/cf/follow_host.mjs target/cf/follow.wasm --live --behind 250 --blocks 200 \
        --restart-every 60 --dup --shuffle            # live mainnet under a node host like the Chain DO

## The block ingest (ingest branch)

The full-state core's input, without witnesses: `src-tl/cf/ingest.tl`
(prefixes `ig_`, `ir_`) asks the upstream only for what any Ethereum
JSON-RPC serves: `eth_blockNumber`, `eth_getBlockByNumber(n, true)` and
`consensus_getFinalization({height})`, and, only for a transaction whose
JSON it cannot re-encode (a 0x76 with a key authorization or an AA
authorization list), `eth_getRawTransactionByBlockNumberAndIndex`. No
`eth_getProof`, no traces, no `debug_*`. The upstream is `rpc=`
(https://rpc.tempo.xyz in the configs here).

- **Blocks rebuilt from JSON.** Tempo's header (general and shared gas
  limits, the millisecond part, the Ethereum header, the consensus context)
  and every transaction type (legacy, 0x1, 0x2, 0x4, 0x76 with secp256k1,
  P256, WebAuthn, keychain and configurable-account signatures; a
  secp256k1 v tried as 27 + parity, then as the parity) are RLP-encoded
  again. Before the follower sees a block, keccak(header) must equal the
  block's hash and keccak(envelope) every transaction's hash; a block that
  fails is never fed (`err`, retried after a backoff). The follower then
  verifies the certificate against that hash, links the block to its
  parent, executes it and checks the roots, bloom and gas.
- **Finalized only, block by block.** One fetch in flight: the head, then
  blocks from `next` (up to 32 a fetch while behind, `ahead=`) with their
  certificates; a block is applied once its certificate exists, so there is
  nothing to roll back at the tip. At the tip the next poll waits
  `poll_ms=` (default 250). A block counted bad stops the ingest
  (`stopped` in tf_status) unless `stop_bad=0`: the store's commits are
  irreversible.
- **Embedding.** The full-state core (`src-tl/cf/full.tl`) gives
  `cfx_ready`, `cs_head_num`, `cfp_restore` and `cfp_save` and calls
  `ig_init`, `ig_cfg`, `ig_tick`, `ig_fetched` and `ig_rpc`; each step
  that imported blocks commits once: the ingest's record (table 8, key `i`:
  counters, last hash, the bad-block ring), `cfp_save()`, `pg_sync()`.
  `scripts/cf-ingest-core.sh` builds a test core with no store
  (`tests/cf/ingest_step.tl`), which checks header, body, transactions
  root, senders and certificate but cannot execute (exec and state na).
- **tf_status**: height, hash, ok, bad, err, fin_ok, fin_desc, blocks, txs,
  import_us, next, head, lag_blocks (the upstream's head minus the height),
  lag_ms, last_txs, posts, calls, raw_txs, stopped, wcap, uncommitted,
  fin_us_avg and fin_us_max (the follower's certificate checks of blocks,
  this instance, in us), id_epoch, id_verified, id_bad, id_us_avg,
  id_us_max, id_source (the identity, below), bad_fields, bad_last, last.

Measured (the test core under the node host on the shared box, live
https://rpc.tempo.xyz):

- **Rebuild** (`node tests/cf/ingest_rlp.mjs target/cf/ingest.wasm
  <JSON of 3,000 recent blocks>`): 1,234 blocks with transactions
  (51,971,589..51,974,588), every header hashing to its block's hash; 1,543
  transactions, 1,537 rebuilt from the JSON with their hashes, the 6 with a
  key authorization left for the raw fetch (in that range: 1,281 0x76, 193
  0x2, 66 legacy, 3 0x4).
- **Live at the tip** (`node tests/cf/follow_host.mjs target/cf/ingest.wasm
  --live --behind 2 --blocks 3600 --cfg stop_bad=0`): 3,600 blocks
  51,977,085..51,980,684 in 1,933.9 s (1.861 blocks/s, the chain's pace),
  2,017 txs, err 0, fin_ok 3,600, header, body, transactions root and
  senders ok in all 3,600, 1 transaction fetched raw. From the block's
  timestamp to its import: median 839 ms, p90 984, p99 1,077, max 2,301 (the
  first block); lag_blocks (head minus height when imported) median 0, p99
  0, max 2. Upstream: 1.51 POSTs, 4.53 calls and 7,258 bytes a block. Core
  CPU a block median 34.8 ms, p99 80.4 (no execution in this core).
- **With the full-state core** (lane C's scripts/cf-full-core.sh with
  `CF_INGEST='src-tl/cf/badring.tl src-tl/cf/ingest.tl'`, its TLSNAP02 of
  block 49,882,120 imported through the core in 167 s into a 2.56 GB
  SQLite file, then `node tests/cf/full_host.mjs <core> --db <file> --keep
  --live 300 --cfg 'rpc=https://rpc.tempo.xyz\npoll_ms=250\ncommit_blocks=<k>'`
  runs back to back): 45,866 consecutive mainnet blocks
  49,882,121..49,927,986, 21,843 txs, every block with every check ok
  including its state root, 0 bad, 0 err, 0 rollbacks. Catching up at 32
  blocks a fetch: 23.9 to 25.7 blocks/s, 27.8 to 30.5 ms of wall time in
  tf_step a block (the harness timed wall time, at load 2 to 6) and 2.1
  calls a block at commit_blocks 1 and 8 (one commit a step), 15.5 to 16.8
  rows written a block; at commit_blocks 64 (the write-back layer holding
  the rows across steps) 12.2 rows a block. In process CPU (full_host.mjs
  timing with process.cpuUsage, 400 blocks 51,981,781..51,982,180) a block
  costs 24.9 to 25.5 ms whatever the commit interval, and rows written a
  block fall from 45.1 (a commit a block) to 14.3 (every 64). The ingest
  commits at most every 256 blocks (commit_blocks=), the RPC's queue
  (tfr_flush before each commit).

- **Offline gate** (`sh tests/cf/ingest_replay.sh`, `cf_ingest` in
  scripts/test.sh): the rebuild over 24 recorded blocks with every type
  above, then a recorded 24-block window (51,972,210.., 4 blocks with key
  authorizations, 6 raw transactions) replayed plain and with every answer
  twice, shuffled, and a restart after each of the first 6 FETCHED steps,
  and with commits batched every 8 blocks.

### The network identity: what is verified, and the trust root

A certificate is a BLS threshold signature under the network identity (the
DKG's group key) of its epoch, and the identity of epoch e is in the DKG
outcome in the extra data of the boundary block e x 21600 - 1. The ingest
learns nothing from the upstream it has not proven:

- **The trust root** is the identity compiled into tempolang's node/fin.tl
  for mainnet (`nfin_anchor`, valid from epoch 2042, `NFIN_ANCHOR_EPOCH`):
  a checkpoint in the code, not genesis (rpc.tempo.xyz serves no
  certificates for early heights; `consensus_getFinalization` answers from
  block 44,107,199 on).
- **The walk.** Before the first block, for each epoch e from the last
  proven one (the anchor's, on a fresh chain) up to the next block's, the
  ingest fetches the boundary block (e + 1) x 21600 - 1
  (`eth_getBlockByNumber(b, false)`) and its certificate (32 boundaries
  a POST). Its header is rebuilt from the JSON and must hash to the block's
  hash; its certificate must verify (`nfin_verify`: the payload is that
  hash, the epoch is b / 21600, both signatures under e's proven
  identity). Only then is its outcome learned, as e + 1's identity (the
  follower's K line). Epochs are walked in order, so the follower's round
  order holds. A boundary that fails either check is never learned: it is
  counted (`id_bad`, and `err` with `ig_err 8` header or `ig_err 9`
  certificate in the log), and asked again after a backoff that doubles to
  32 s; no block is imported meanwhile.
- **Kept.** The last proven (epoch, identity) is in the ingest's record
  (committed after each walk step and with each block commit), so a boot
  proves only the boundaries since the last commit, none within an epoch.
  While following, the follower learns the next epoch's identity from the
  boundary block it verified (as before), and the record follows it.
- **tf_status**: `id_epoch` (the proven epoch), `id_verified` (boundaries
  proven), `id_bad`, `id_source` (`anchor` or `chain`), `id_us_avg` and
  `id_us_max` (the walk's certificate checks), `fin_us_avg` and
  `fin_us_max` (blocks').
- **Gate** `cf_ingest_id` (`sh tests/cf/ingest_id.sh`, fixture
  `tests/cf/fixtures/ingest_ids_2042_2406.bin.gz` from
  `node tests/cf/fetch_ids.mjs 2042 2406 OUT`, only
  `eth_getBlockByNumber` and `consensus_getFinalization`): the 364
  boundaries 2042..2405 proven and learned in order from the anchor, a boot
  over the committed pages proving none and following the 24-block window
  with the learned identity, then a boundary whose extra data was changed
  (header hash), one whose certificate was changed, and a record whose
  identity is a different G2 point (the boundary signed by a key the node
  does not trust): each refused at least twice and never learned.
  `cf_ingest` boots over the walk's pages.

Measured (this change on main, tempolang 488ae5f):

- **Mainnet today**: from the anchor to epoch 2411, 369 boundaries, every
  one a reshare (the identity unchanged since epoch 2042), all proven.
- **In wasm under node** (`node tests/cf/follow_host.mjs
  target/cf/ingest.wasm --live --behind 2 --blocks 300 --cfg stop_bad=0`,
  the shared box at load about 5): the walk's 369 certificate checks
  id_us_avg 23,257 us, id_us_max 43,694; then 300 blocks
  52,088,106..52,088,405 at the chain's pace (1.883 blocks/s), fin_ok 300,
  err 1, fin_us_avg 28,531 us a block, fin_us_max 100,772 (core CPU a
  block median 29.4 ms, so the certificate is most of it). In one step
  (`#fin`, k = 100, block 51,972,210's certificate): 19.3 and 19.0 ms a
  check.
- **On Cloudflare** (the test core as worker `tempoflare-cons`, chain
  `cons1`, `TF_START` 5 blocks behind the finalized head,
  `TF_CONFIG="poll_ms=250\nstop_bad=0"`): its first alarm proved the 369
  boundaries and caught up (id_epoch 2411, id_verified 369, id_bad 0,
  id_source chain). /status at 20:31 UTC (2026-12-03), 2,306 blocks in,
  across a redeploy and a restart: height 52,088,991, fin_ok 2,306 of
  2,306, err 3 (fetches retried), id_bad 0, lag_blocks 2, lag_ms 1,893,
  lag_finalized 3, 0 rollbacks (this test core cannot execute, so every
  block counts bad for exec / state na). Inside a Durable Object the clock
  does not move during compute, so the core's fin_us reads 0 there; the cost
  is measured with `POST /_tf/finbench?k=200&reps=5` (admin; body: block
  51,972,210's number, hash and certificate): one RPC step running the
  certificate check k times (`#fin`, the identity's line table cached as
  for a block), bracketed by an awaited `scheduler.wait(1)` and less the
  same step with k = 0 (1 ms), with the alarm loop paused: 29.0, 29.2 and
  27.8 ms per check (the median of 5 reps, in 3 runs; reps ranged 24.8 to
  32.6 ms). k = 400 x 5 reps exceeds the invocation's CPU limit (error
  1101). A restart of the object (`/_tf/restart`, after the redeploy)
  proved no boundary again (id_verified stayed 369).

Every core's tf_status also shows `bad_fields` (per verdict field, hdr
through fin, the blocks whose value was not ok) and `bad_last` (the last 8
bad blocks), kept in the commit record (`src-tl/cf/badring.tl`, gate
`cf_bad`: a tampered certificate is counted fin=bad and survives restarts).

## The validator (consensus branch)

docs/CONSENSUS.md in full. The Validator DO (host/worker.js class Validator,
deployed with TF_VALIDATOR=1) runs tempolang's voting Simplex validator
(drivers/sx_validator.tl, its build list src-tl/tests/sx_validator.files)
as a wasm-tf core, scripts/cf-val-core.sh: src-tl/cf/peers_cf.tl gives
net/peers.tl's API over the host's connections (each peer's TCP
connection one WebSocket of a tunnel, authenticated inside the core with
commonware's SAKE handshake and CUPS records), src-tl/cf/val_step.tl runs
the validator's main loop as steps. The ABI gains CONN_OPEN, CONN_DATA and
CONN_CLOSE events (5, 6, 7) and CONN_SEND and CONN_CLOSE actions (6, 7).
patches/tempolang/0001 (the resolver keeps 2 blocks for peers in a
wasm-tf build, not 64 of 8 MiB) applies to a private copy of
net/resolver.tl until tempolang has it.

In tempolang's tests/node/tlnet localnet (7 slots, 5 live, a quorum exactly)
with four native full-state validators and slot 6 on Cloudflare
(https://tempoflare-consv.gakonst.workers.dev, edge SEA; bash
tests/cf/valnet/cf.sh URL 180): 102 heights finalized in 167 s, every one
with the DO's finalize vote, through two DKG reshares (epochs 0, 1, 2, the
DO entering each with its new share), 1,060 votes BLS-checked by the DO (0
bad), 0 rollbacks; a proposal to its finalization at the natives 425 ms at
p50 (294 ms with the same core in local workerd). A DO reset mid-run (as an
eviction would) stalled the network: the validator does not journal to DO
SQLite yet. Gates: cf_val (tests/cf/val_smoke.sh: boot as slot 6, refuse
another slot's share) and, with VALNET=1, tests/cf/valnet/gate.sh (the
localnet with the core under node: 44 heights, all with slot 6's vote,
epoch 1 with a share).

## Blocks from peers (p2p branch)

The Peer DO (host/worker.js, its own worker under deploy.sh TF_P2P=1) runs
tempolang's p2p_fetch, compiled to wasm by scripts/cf-p2p-core.sh, on
outbound TCP sockets: its blocking syscalls are host imports that JSPI
suspends on. It dials Tempo nodes from https://peers.tempo.xyz over RLPx,
speaks eth/68 and tempo/1, and hands every block that came with its own
finalization certificate to the Chain DO as a "#p2p" event. The ingest
feeds it (ig_p2p) only when it is the next block, has its own certificate
and its epoch's identity is proven, through the follower's usual checks;
the RPC poll stays for catch-up, the identity walk and gaps, and slows to
p2p_poll_ms= while peers deliver. Cloudflare allows outbound TCP to any
port but 25 and its own addresses, and has no listen and no UDP, so the
node is a dialing peer without discovery. Measured on Cloudflare (GET
/_tf/p2p?times=1): the one Tempo node that accepted a Cloudflare RLPx
session had each block whole 1,088 ms after its timestamp (median of 474
blocks), later than upstream's RPC served the same blocks' certificates
(666 ms): p2p came first for 6 of them. Peers that had seen failed sessions
from an address refused it for a while (reth bans them).
docs/P2P.md has the details, the limits with their evidence and what would
make p2p the faster input.

    sh scripts/cf-p2p-core.sh                                   # target/cf/p2p.wasm
    node tests/cf/p2p_feed.mjs target/cf/ingest.wasm tests/cf/fixtures/p2p_52089302_59.txt.gz \
        tests/cf/fixtures/ingest_ids_2042_2406.bin.gz,tests/cf/fixtures/ingest_ids_2406_2411.bin.gz   # gate cf_p2p
    TF_P2P=1 TF_ACCOUNT=... TF_NAME=... TF_CHAIN=... sh scripts/deploy.sh app CORE.wasm   # two workers: <name>, <name>-peer

## Status

See "What is real" below, updated as each piece lands with the command that
proves it. docs/DESIGN-stateful.md is the stateful node's storage design
(commit batching, replay, one Chain DO and what would add shards or
replicas), measured with tests/cf/stateful_bench.mjs. docs/E2E.md is the
headline latency: each block from its payload's arrival to verified and to
durable in the DO, per stage, as /status's e2e and GET /_tf/blocks show it
(measured with scripts/e2e.mjs).

## What is real

### The host (host branch)

Every number below names the command that produced it, run on the shared
5-core x86-64 box with two other agents building (load average 1 to 2.5),
under wrangler 4.169.1's local workerd. **Local is not production**: DO
SQLite and R2 are local files there, and none of this has run on Cloudflare.

- **The host runs end to end.** `node tests/cf/e2e.mjs` (15 s) passes 14
  checks with the hand-written toy core: `worker.js` imports only
  `cloudflare:workers` and `./core.wasm`; RPC to edge to Chain DO to wasm
  step to reply; halt, write without pg_sync and write after pg_sync each
  roll back (HTTP 500, counter unchanged); the alarm loop follows 20 blocks
  from a mock upstream in about 1.5 s with the running hash equal to the one
  node computes, through a 500 on block 7 and a 1.5 s stall on block 11
  (both fetched twice, so FETCHED repeats); BLOB_PUT lands in local R2 and
  the edge serves `tf_getBlock [5]` from it (`x-tf-source: r2`) and as
  `GET /blob/` with an immutable cache header; BLOB_GET comes back as an
  event; a Replica DO tails the diff log to the chain's height and hash,
  and a second one boots from a snapshot; then every wrangler process is
  SIGKILLed mid-follow (at height 23), restarted on the same state, and the
  follower carries on to 30 with the matching hash.
- **The tl0 core runs in workerd.** `TL0C=<tlc with wasm-tf>
  scripts/cf-core.sh target/cf/toy-tl.wasm` compiles src-tl/cf/toy.tl +
  abi.tl + imports_wasm.tl to a 13,542-byte module, and `TF_CORE=target/cf/
  toy-tl.wasm node tests/cf/e2e.mjs` passes the same checks (rollback is
  skipped: that toy has no canary methods, the DST covers it; BLOB_GET is
  checked by its archive pointer reaching 20). The compiler was tl0c's wasm
  backend from the wasm workstream's uncommitted tree (tlc sha256
  69c0c081…, tl0c/wasm.tl sha256 144e1d7a…), not this branch's seed.
- **The tl0 side of the contract** (`sh tests/cf/run.sh`, 7 s, also
  `GROUP=cf bash scripts/test.sh`): 14 PASS. abi.tl and worker.js agree on
  9 constants; the core alone checks with 78 functions all @total, 0
  unproven, 0 violations; the DST (src-tl/cf/sim.tl driving toy.tl) passes
  seeds 1..1000 in about 0.9 to 1.3 s over 374,549 steps with 19,649
  crashes, 9,833 rollbacks, 7,834 lost actions, 31,470 duplicate events and
  7,725 not-yet-visible R2 reads; seeds 1, 8 and 124 replay to the same
  trace hash; each of the 5 canaries fails (apply without the h + 1 check:
  997 of 1000 seeds; height only in memory: 921; no pg_sync: 1000; rely on
  R2 read-after-write: 783; mark archived when emitting BLOB_PUT: 373), its
  first failing seed reproducing alone.
- **Costs inside workerd** (`node tests/cf/bench.mjs`, 66 s; a cost inside a
  step is (t(n) - t(0)) / n timed by the client, median of 5, because Workers
  freeze Date.now() during synchronous JavaScript):

  | What | Cost |
  |---|---|
  | a step that does nothing (RPC in, REPLY out) | 3.3 µs |
  | a step with one pg_put + pg_sync (commit, diff, outbox) | 153 µs |
  | a tf_status step (5 pg_get, JSON reply); the tl0c-built toy's (3 pg_get) | 58 µs; 46 µs (`TF_CORE=… node tests/cf/bench.mjs`) |
  | raw SQLite upsert, no wasm: in one transactionSync / one each | 20 µs / 52 µs |
  | `now()` from wasm | 0.10 µs |
  | pg_get from wasm, 32 B / 4 KiB hit | 9.2 µs / 22.7 µs |
  | pg_put in one transactionSync, 32 B / 4 KiB (with the diff) | 21 µs, 46,731/s / 83 µs, 12,069/s (49 MB/s) |
  | R2 put / get, 4 KiB (sequential) | 1.95 / 0.62 ms |
  | R2 put / get, 1 MiB | 15.9 / 1.9 ms |

  Before the diff log was batched, one R2 object per step made a writing
  step cost 478 µs (same bench, earlier commit).
- **Memory** (`node tests/cf/bench.mjs`, resident set of the workerd
  process that runs the worker; it holds wrangler's own workers too, so the
  first number is not the isolate's): booting the core adds 3 MiB, and
  writing every wasm page adds its declared size exactly (64 MiB: 144 to 208
  MiB; 100 MiB: 139 to 239 MiB). With the memory exported, a rollback and
  reboot adds a second memory until GC (100 MiB: 239 to 342 MiB), which
  would break the isolate's 128 MB; with `tf.memory` imported it stays (240
  to 243 MiB). So a 100 MiB core leaves about 28 MB (est.) for the JS heap
  and the host's copies of events (up to 4 MiB each) under 128 MB, and the
  core should import its memory.
- **Deployable.** `npx wrangler@4.169.1 deploy --dry-run` on host/wrangler.toml
  (both DOs as new_sqlite_classes, R2 binding BLOBS) passes: 31.36 KiB
  upload. Never deployed (no credentials here).

Not yet: a real deploy and production numbers; a streamed snapshot (the
Chain DO builds one in memory, at most 64 MiB); replicas tail on read and
reboot the core after any diff (a PAGES event would let it invalidate only
those keys); Replica DOs are named by continent, with no locationHint; the
edge parses JSON in JS, not in wasm; no Cache API in front of R2 reads; the
sim does not model the diff log, replica writes or the 30 s fetch timeout;
the tl0c wasm backend is not in this branch's seed.
### The wasm backend (branch wasm)

`tlc build0 wasm` (`TL_TARGET=wasm scripts/build0.sh`) compiles a tl0
program to a WebAssembly module instead of the x86-64 ELF:
`src-tl/tl0c/wasm.tl` (a syntax-directed generator next to gen.tl, on the
same front end, decls and safety checks; gen.tl's x86 code is also
generated and discarded, so its @insns budgets and limits reject the same
programs) and `src-tl/wasm/mod.tl` (the module writer). One memory, min ==
max (4 GiB by default, `TL_WASM_MEM` MiB), globals at their gv_addr moved
to 64 KiB, mmap and arena_alloc bump allocators that trap when the heap is
exhausted (the arena is carved at first use: `TL_WASM_ARENA` MiB, default
1 GiB); every check gen.tl emits traps the same way, except those the
safety pass proved (`t0_pv`: + - * / % << >>, indexes, fuel counters,
store8/shift arguments) and the depth count of depth-free functions;
memarg offsets take constant field and array offsets. A trap is
`unreachable`. `tlc build0 wasm-tf` writes the host ABI's shape:
`@import("tf", "name")` functions become imports (their bodies are the x86
build's stand-ins), `@export("name")` functions exports, and the memory is
imported as `tf.memory` and exported again. `TL_WASM` is a const the
compiler defines (0 on x86, 1 in wasm): the JIT and cpuid probes, the
precompiles' JIT mode and the large lazy mappings choose their portable
path or wasm size with it (`X - TL_WASM * (X - Y)` in a const, `if TL_WASM
!= 0 { ... }` in code, which gen.tl folds away). A function's token count
still changes, and gen.tl's inlining reads token counts, so an ELF can
change where those guards were added (the full-state follower's code is 420
bytes shorter; the statetest ELF is byte-identical, `cmp` below).

| What | Command | Result |
|---|---|---|
| bootstrap | `sh scripts/bootstrap.sh` | seed == stage1 == stage2 (2,815,510 bytes) |
| tl0 corpus, x86 vs wasm (stdout + exit code, rejects with the same message) | `bash tests/wasm/run.sh` (tests/tl0, tests/safety ok_*, tests/units ok_*) | 582 passed, 0 failed, 18 skipped (tests/wasm/skip.list: >4 GiB globals or arenas, call2/JIT, mprotect faults, fork, calldepth in x86-inlined bodies, load8(0)) |
| EVM statetests under wasm | `WASM=1 bash tests/evm/run.sh` | Cancun 1219/1219 (x86: 1219/1219) |
| Tempo vectors under wasm | `sh tests/wasm/t2.sh tempo` | TOTAL 231 0, wasm stdout == x86 stdout |
| crypto drivers on their vector files, x86 vs wasm | `bash tests/wasm/crypto.sh` | 32 passed, 0 failed (keccak, sha256, sha512, ripemd160, blake2f, blake3, hmac, bn254, ed25519, x25519, p256, webauthn, secp256k1 ecrecover and sign, transcript, chacha20poly1305, hooks; bn254's JIT-vs-tl differential skipped) |
| EIP-2537 vectors under wasm | `sh tests/crypto/eip2537/run.sh $PWD/tests/wasm/tlc.sh` | vectors=1413 pass 1413 fail 0 |
| the host ABI's shape | `seed/tlc build0 wasm-tf < tests/wasm/tf_abi.tl` (with the file separator), `node tests/wasm/tf_abi.mjs core.wasm` | 14 passed (imports only module tf and tf.memory min == max, exports memory and tf_init/tf_in/tf_step/tf_out, an RPC and a TICK step) |
| x86 unchanged where it must be | statetest built from HEAD~ and from this tree, `cmp` | identical |

Speed: the EVM opcode bench (src-tl/exec/drivers/bench.tl), `ITERS=300000
RUNS=2 bash tests/wasm/bench.sh`, node 24 on the shared 5-core box with
other jobs running (so x86 is slower than on a quiet box), ns/op:

| bench | x86-64 | wasm | wasm/x86 |
|---|---|---|---|
| arith | 36.55 | 67.83 | 1.86 |
| stack | 22.25 | 32.90 | 1.48 |
| mem | 13.05 | 36.13 | 2.77 |
| mul | 23.79 | 79.15 | 3.33 |
| div | 22.71 | 45.89 | 2.02 |
| kecc | 78.90 | 214.80 | 2.72 |
| sload | 28.84 | 82.31 | 2.85 |

Before the generator dropped the proven checks and folded offsets, arith
was 99.12 ns/op on wasm against 23.31 on x86 (4.25x, ITERS=200000 RUNS=1,
the same box); the two runs' x86 numbers differ by the box's load, so the
ratio is the measure (4.25x to 1.86x on arith). mul is the widest gap:
mulhi, adc and sbb are helper calls (no 64x64->128 multiply in wasm's MVP).

Not yet: the follower. The full-state follower
(`STATE_FILES=full sh scripts/node-follow/build.sh $PWD/tests/wasm/tlc.sh
out`) builds for wasm (2.06 MB module, 6,522 functions) and starts
replaying a 4-block, 1,000-transaction synthetic chain
(`BLOCKS=4 TXS=200 ACCOUNTS=2048 scripts/node-replay/synth.sh`, which the
x86 follower replays with all_ok=4), but its static globals are 2,053.5 MiB
(est., `node tests/wasm/globals.mjs <its files>`: pend_buf 512 MiB, inb
256 MiB, tf_lbb, fl_raw and yf_buf 128 MiB each, ...) and its lazy
mappings several GiB more; with the first sizes cut for wasm (follower
input buffers, the trie pool, the state tables, journals and capture sets)
it gets through snap_load's st_init and stops at sf_init with the 4 GiB
heap exhausted (`TL_WASM_TRACE=2 node tests/wasm/run.mjs follow.wasm`
lists every mapping of 1 MiB or more with its callers). The 120 MB
follower needs the rest of that ledger sized for wasm and the paged store.
### The state store (store branch)

Every number below names the command that produced it, on the shared
5-core box with two other agents' jobs running (load average 5 to 10), so
timings are noisy; (est.) marks arithmetic.

- **DST** (`bash tests/cf_store/run.sh`: 26 passed, 0 failed). 8 seeds x 300
  blocks at the default sizes and at tiny ones (tests/cf_store/tiny_cfg.tl:
  every cache evicts, 17,521 to 27,911 slot evictions a run): random writes,
  nested checkpoints and reverts, roots in the middle of blocks, and per
  block a commit, an abort, a crash in the middle, a crash after the root or
  a crash in the middle of the commit (the device dies after 1..40 writes);
  every root equals store/mpt.tl's from scratch (alloy-trie's HashBuilder
  over the model) and every reopen reads back every account and slot; every
  plain commit's TLDIFF01, decoded by the driver on its own and applied to
  the model as committed before the block, gives the model after it. The
  file device reopens at its last commit, and three runs killed with SIGKILL
  reopen at one of their commits. Canaries 1..6 (a dropped slot row, trie
  rows that never reach the device, a revert that keeps the slot count, a
  moved leaf's stale reference, an abort that keeps its slots, a reused
  incarnation) are each caught (6, 6, 6, 6, 6 and 2 of 6 runs). The DST found
  two real bugs on the way: an aborted block's incarnations reused (its
  trie rows then read as a live trie) and a journal of 6 MiB that one
  8,000-transaction block overflowed.
- **Replay, synthetic chain** (`scripts/node-replay/synth.sh` with
  SIGNERS=2 BLOCKS=100 TXS=4000 ACCOUNTS=20000: 100 blocks, 404,000 txs,
  21.99 Ggas): every state root, receipts root, bloom and gas matched with
  STATE_FILES=cf, from the genesis lines (`all_ok=101`) and from the block-0
  TLSNAP02 (`all_ok=100`, `sh tests/cf_store/replay.sh <synth dir>`).
  `sh tests/cf_store/replay_ab.sh`, 3 interleaved runs from the snapshot:
  full 1,267.0 / 1,285.7 / 1,098.0 Mgas/s, cf (device in memory) 982.6 /
  868.9 / 856.3, medians 1,267.0 and 868.9 (cf at 0.69x). Per block
  (TL_CF_STATS=1, 100 blocks of 4,040 txs): 4,655 pg_get (3,031 found,
  805 KB), 20,508 pg_put (3.82 MB: the commit), 1 pg_sync; 10,013 trie rows
  written (3.64 MB), 7,346 slot rows, root 57.1 ms and commit 13.5 ms, so
  17.5 us/tx of root and commit (est.) against the disk node's 24 us/tx
  serial-chain budget (docs/DISK_NODE.md) for everything; 72% of trie row
  reads hit the 16,384-row cache (6,843 of 9,529).
- **Replay, mainnet** (STATE_FILES=cf follower): blocks 3841..4260 from the
  follower's TLSNAP02 of block 3840 (tests/node/vectors), 420 of 420 all ok
  (`sh tests/cf_store/replay.sh`); and from genesis, blocks 0..55,999
  fetched from https://rpc.tempo.xyz (scripts/node-replay/fetch.sh), 56,000
  all ok, 56,257 txs, through the first epoch boundary (block 21,599).
  Early mainnet blocks are nearly empty: 1.1 pg_put a block on average.
- **Snapshot import** (the follower's U line, `cf/snap_import.tl`): the
  synthetic chain's block 0 (20,025 accounts, 40,214 slots, 9 codes, 5.5 MB)
  in 568 ms in 4 chunks, root ok; mainnet 3840 (16 accounts, 50 slots, 5
  codes). Mainnet's 733 MB TLSNAP02 was not reachable from this box, so its
  import time and SQLite size are not measured: at the synthetic chain's
  device bytes per entry (the memory log grew 259.8 MB over 100 blocks of
  writes, not a size), an estimate needs a run.
- **Replica path** (`drivers/cf_replica.tl`, `sh tests/cf_store/replay.sh`):
  the snapshot, then every block's TLDIFF01 the follower wrote
  (TL_CF_DIFF): mainnet 420 diffs (113,200 B, 270 B a block) and the
  synthetic chain's 100 diffs (109.1 MB, 1.09 MB a block of 4,040 txs) all
  applied with every root the diff's, the synthetic ones in 8.28 s (83 ms a
  block).

Not done: (the wasm build of the store is the full-state core below) a batched
pg_get (the block's keys are known only as it executes; 4,655 gets a
synthetic block, 0 on early mainnet), mainnet's big TLSNAP02, and trie rows
written per block (10,013 for 4,040 txs) cut further.

## The node store (state branch)

The Chain DO core with state: `scripts/cf-state-core.sh` builds the
stateless witness follower of `scripts/cf-follow-core.sh` with a store
of trie nodes in the Durable Object's SQLite (`src-tl/cf/nodes.tl`,
prefix `pn_`), so it asks `eth_getProof` only for keys whose trie paths
the store lacks. Everything lives in the one Chain DO: the nodes in its
SQLite, node/witness.tl's table as the cache in wasm memory, one write
per window.

| table | key | value |
|---|---|---|
| 6 | trie (32 B: zeros for the account trie, keccak(address) for a storage trie), path length (1 B), path (packed nibbles) | the RLP of the node at that path |

- **Rows by path, trusted by hash.** A row is overwritten when its path's
  node changes, so SQLite holds about one row per node of the state the
  follower touched, not every version (a hash-keyed first cut grew 14,802
  rows / 5.2 MB in 320 blocks against 8,053 / 2.6 MB by path). A node is
  read for the hash its parent names and `wt_add` keys it by its own
  keccak, so a stale row (path rewritten, account recreated) is a miss,
  never a wrong node.
- **Proofs only for misses.** Before phase 2 (plan.tl's hook `pn_proofs`)
  every proof request at a block's parent is walked from the window's
  parent state root: an account, and slots, whose paths end at a leaf or
  an absence are dropped from the request; a request left with nothing is
  not sent. The walk leaves the nodes in the table for the dry runs and
  the import, and at a two-child branch also reads the other child (the
  node a deletion collapses onto). Later blocks of the window read the
  nodes earlier blocks' dry runs hashed (`wt_fresh`).
- **One write per window.** `pn_flush` (before `dq_save`'s pg_sync, in
  the same transaction as the planner's counters) walks the window's last
  state root through the table and writes, at its path, every node it
  reaches that did not come from SQLite: the post-state's new nodes and
  the proof nodes still in use.
- **Losing a write costs a proof, never a root.** A node the store lacks
  is fetched as before (the stateless path), so a full table, an eviction
  before the flush or a stale row degrade to fetches; every block's state
  root is still the follower's own check.
- **Seams.** tempolang node/witness.tl asks `wt_fault(h)` on a table miss
  and calls `wt_fresh(rlp, cap, n, h)` for every node it hashes
  (node/witness_store_none.tl is the default, no-ops); the planner calls
  `pn_proofs` and `pn_flush` (src-tl/cf/nodes_none.tl in the stateless
  core, `CF_NODES` in scripts/cf-tlc.sh). Path-keyed rows can't answer
  `wt_fault` (it has only a hash), so the walk reads ahead instead.

### How the state gets there

- **Lazy (built).** The store starts empty and fills with what the
  follower touches; eth_getProof only for misses, the proof nodes written
  back. Incremental, no bootstrap, and a restart keeps the rows. It
  never reaches zero proofs: brand-new keys (Tempo 2D nonce slots, new
  accounts, new balances) are absences under subtrees nobody touched, and
  the EIP-2935 history slot of each block is a different one of 8,191
  until the ring has gone round once (about 73 min at 0.54 s a block).
  Measured, below: 3.6 proof calls a block after 320 blocks, against
  5.66 stateless.
- **Bootstrap (next).** A TLSNAP02 of mainnet (733 MB at block 48,874,499,
  docs/STORAGE.md) streamed from R2 into table 6 by path (the import
  writes the trie it rebuilds), then the follower from the snapshot's
  block: zero proofs from the first block, the store at roughly the
  state's size (est. 1 to 2 GB of rows, within a DO's 10 GB). It needs
  the snapshot in R2 (not reachable from this box) and a streamed import
  across many alarms (each step is one transaction). A middle way that
  needs neither: pre-warm the few hot contracts (the history contract's
  8,191 slots in 82 batches of 100, the fee and nonce precompiles' top
  levels) once at start, which removes the per-block history miss (28% of
  the proofs left).

### What is real (state branch)

On the shared 5-core box under `node tests/cf/state_host.mjs` (node 24,
tests/cf/follow_host.mjs's host: pg_* in Maps, so SQLite costs are counts,
not workerd timings), live against https://rpc.tempo.xyz:

- **320 live mainnet blocks** 51,780,160..51,780,479 (`node
  tests/cf/state_host.mjs target/cf/state.wasm --blocks 320 --behind 340`):
  ok 320, bad 0, fin_ok 320, 0 rollbacks, every state root matched.
  Module 1,696,052 B, memory 96 MiB (arena next 99,422,704 of
  100,663,296), witness table at most 2,350 entries / 802 KB of
  8,192 / 4 MiB.
- **Fetches fall as the store warms**, per quarter of the run (80 blocks
  each): eth_getProof calls a block 4.28, 2.90, 3.67, 3.69; proof bytes a
  block 63, 43, 54, 52 KB; all upstream bytes a block 108, 84, 111, 116 KB;
  in the last quarter 550 of 613 requested accounts and 1,783 of 2,310
  slots came from the store and 274 of 613 requests were sent. The
  stateless core over 320 blocks of the same harness (51,778,594..913):
  7.1 proof calls a block, 132 KB of proofs and 194 KB in all (inflated by
  its 3 arena rollbacks, see below); the x86 reference measured 5.66 calls,
  89 KB of proofs and 135.5 KiB in all. The misses left are new keys: of
  1,163 calls, 324 the EIP-2935 history contract (one a block), 251 the
  NONCE precompile, 95 0x403c..., the rest TIP-20 balances and the fee
  manager.
- **SQLite**: 8,053 rows / 2,575,464 B (keys and values) after 320 blocks,
  growing about 22 rows / 7 KB a block at the end; written 52.8 rows
  (18.5 KB) a block in the last half, all in one transaction a window of 8
  blocks; read 75.7 rows a block (61.2 found, 0.37 stale).
- **CPU** per block in the core, median 32.7 ms, p99 51.5 ms (the
  stateless core 43.6 / 68.6 ms on the same harness), max step 359 ms (a
  window's import).
- **Offline gate** (`sh tests/cf/state_replay.sh`, the cf_state gate in
  scripts/test.sh, 13 s): a recorded 24-block window
  (tests/cf/fixtures/state_51942186_24.bin.gz, re-recorded on tempolang
  main since upstream no longer serves proofs for the older window)
  replays with every check ok, the second and third windows send 89 of 95
  proof requests and take 141 accounts and slots from the store, and the same
  holds with every answer twice, shuffled, and a restart after each of
  the first 6 FETCHED steps.
- **Found on the way** (both cores): tempolang node/state_store.tl copied
  every code of every block into the bump arena, so the 38 MiB wasm arena
  ran out after 100 to 150 blocks (a trap in prestate_account, rolled
  back; the stateless core's live gate restarts every 60 blocks, which
  hid it); a block's codes now share one buffer (2 MiB in wasm-tf). And a
  branch that collapses onto a sibling which is itself a branch deeper
  than the grinder's 5 nibbles leaves the block `state=na` in both cores
  (51,778,914 and 51,779,020); the store answers it once the sibling was
  ever touched.

Not yet: the bootstrap; keeping the witness table across windows (plan.tl's
dq_wend clears it, so every window reads its rows again); fewer rows
written (52.8 a block is about 8.5 M rows a day at 160,000 blocks a day,
about $7 a day at $1 per million past the included 50 M a month: a
window's nodes packed into pages of subtrees, or flushing every few
windows, which is safe since a lost write only costs proofs); the
prestate trace is still fetched for execution's values and code (a code
table and reads from the trie would drop it); not run in workerd or on
Cloudflare.

## The full-state core (full branch)

`scripts/cf-full-core.sh` (`target/cf/full.wasm`) is the Chain DO
core with the whole mainnet state and no witnesses: tempolang's follower
(drivers/node_follow.tl) over the cf store (`STATE_FILES`:
`src-tl/cf/store_cfg_wasm.tl`, `dev_wasm.tl`, `store.tl`,
`state_cf.tl`, the device the host's `pg_*` imports behind the
write-back layer `pg_defer.tl`), so every block
executes against the DO's own SQLite rows and its state root, receipts
root, bloom, gas and certificate are checked against the header. No
eth_getProof, no traces, no debug_* and no planner dry runs: plan.tl,
witness.tl and state_store.tl are not linked (a dry run would write into
the real store).

| file | what |
|---|---|
| `src-tl/cf/full.tl` | the snapshot import as events (`cfx_`), the follower's parent across reboots (`cfp_save`, `cfp_restore`), `tf_state` |
| `src-tl/cf/step_full.tl`, `full_wasm.tl` | `tf_init` (store opened, records read, then the ingest's `ig_init`) and `tf_step`'s dispatch |
| `src-tl/cf/snap_wasm.tl` | the follower's snapshot hooks without files; `cfs_header` takes a checked header into the follower |
| `src-tl/cf/pg_defer.tl` | the write-back layer over the host's pages: commit every few blocks, each key written once |
| `src-tl/cf/dev_wasm.tl` | what is left of pg_sim.tl's world on wasm (no device file, stats or diff file) |
| `src-tl/cf/store_cfg_wasm.tl` | the store's caches at about a third of store_cfg.tl (20 MiB), room for the JSON-RPC |
| `CF_INGEST` (default `src-tl/cf/ingest_none.tl`) | the block ingest: `ig_init(start, boot)`, `ig_cfg(n)`, `ig_tick(now)`, `ig_fetched(len, now)`, `ig_rpc(len) -> 0/1` |
| `CF_RPC` (default `src-tl/cf/rpc_none.tl`) | `rpc_full(len)`: methods nobody else answered |

- **Snapshot bootstrap, no R2.** `POST /_tf/snap?chain=X&off=N`
  (host/worker.js, admin) carries bytes of a TLSNAP02 snapshot; each
  4 MiB of it is one `#snap` event (`"#snap"`, u64 offset, bytes), one
  step and one transaction: the bytes go through cf/snap_import.tl into the
  store's write path, the open import block commits (a partial root), the
  parser's state (and a record cut by the event's end) is written to table
  6, and the step's one `pg_sync` commits it all. The answer is
  `{next, phase, block, accounts, slots, codes, err, steps, import_us,
  chunks}`: an offset already in is skipped, one past `next` refused,
  so `scripts/snap-upload.sh URL SNAPSHOT CHAIN` just sends from `next`
  until phase 2 (the last chunk committed and the header's root matched;
  the header is then the follower's parent and its finalization state) or
  3 (refused: magic, trailer, code hash or root). Without the diff log
  (no `BLOBS`) the host no longer keeps a copy of each write in JS.
- **Blocks.** The ingest feeds the follower vector lines through
  follow.tl's line feed: `K <extra>` once per boot, then per block
  `B`, `Z <certificate>` and `R <block RLP>`, after `cfp_restore`
  for the first block of a boot; each block commits into the store
  (`cs_commit` with `cs_nosync`: rows written, no sync); then the
  ingest's own record (table 8), `cfp_save()` and one `pg_sync` at each
  commit (every few blocks, or when `cfp_flush_due()`); steps in between
  write nothing to the host. Store commits are final (only the open block can be aborted), so
  the ingest executes only blocks with a finalization certificate.
- **State reads** (for the RPC, between blocks): `cs_account(addr20,
  nonce_out, bal32, codehash32)`, `cs_sload(addr20, slot32, out32)`,
  `cs_code(codehash32)` (a pointer, length `cs_code_len`),
  `cs_exists`, `cs_has_storage`, `cs_cc`, `cs_head_num`,
  `cs_head_root`.
- **Memory.** 120 MiB declared, 28 MiB of it the arena (static globals
  about 65 MiB, of which the store's 20 and the write-back table's 3.8;
  measured below).

    sh scripts/cf-full-core.sh                                  # target/cf/full.wasm
    sh scripts/cf-full-rpc-core.sh                              # target/cf/full-rpc.wasm: the deployed core (ingest + JSON-RPC)
    sh tests/cf/full_replay.sh                                  # offline gate (cf_full)
    sh scripts/snap-upload.sh URL snap.bin CHAIN                # a snapshot into a deployed core
    node tests/cf/full_host.mjs target/cf/full.wasm --db s.sqlite --snap snap.bin \
        --lines blocks.txt                                      # a snapshot, then blocks (tests/cf/fetch_blocks.mjs)

### What is real (full branch)

Every number names the command that produced it, on the shared 5-core
box with other lanes' jobs running (load 2 to 7), so timings are noisy.
None of this has run on Cloudflare yet; "workerd" is wrangler 4.169.1's
local runtime (DO SQLite as a local file).

- **A fresh snapshot.** `tempo-snap.sh tempo-bin node_snapconv
  snap-fresh.bin` (tempo 1.19.0): mainnet block 51,970,605 (manifest
  tempo-4217-51970600), 365,139 accounts, 11,909,768 slots, 9,283 codes,
  872,290,504 bytes, `root_ok=ok`; the download took 22 min 45 s to 81%,
  then the box restarted and `tempo download` resumed the rest in 5 min
  44 s (it skips finished archives); the conversion 106 s. Tempo now keeps
  its last five snapshots about 10 minutes apart.
- **Snapshot import, x86** (the STATE_FILES=cf follower, pg_sim file
  device): the TLSNAP02 of block 49,882,120 (354,784 accounts, 10,531,181
  slots, 9,049 codes, 780,883,864 B) in 30.3 to 33.8 s, 322 commits,
  `snapshot_root=ok`, peak RSS 329 MiB. Rows left (the device log
  scanned): accounts 354,784 (65.3 MB key + value), slots 10,531,181
  (876.6 MB), codes 9,048 (55.7 MB), trie rows 3,826,902 (1,132.3 MB):
  14.72 M rows, 2.13 GB; loaded into SQLite with host/worker.js's `pg`
  table, a 2,537,172,992-byte file (172 B a row).
- **Snapshot import, wasm** (`node tests/cf/full_host.mjs target/cf/full.wasm
  --db F --snap S`, node:sqlite, a transaction per step): the same
  snapshot in 187 4 MiB steps, 96.7 s of CPU in tf_step (129.9 ms a MiB,
  SQLite writes included), median step 514 ms, the longest 3,993 ms,
  14,960,628 rows written, root ok. The fresh one (load about 6): 208
  steps, 232.8 s of CPU (279.8 ms a MiB), median step 1,035 ms, the
  longest 2,298 ms, 16,522,728 rows written, root ok.
- **Snapshot import, workerd** (`TF_NO_R2=1 TF_CORE=target/cf/full.wasm
  PAGES=1856 scripts/cf-dev.sh`, then `scripts/snap-upload.sh
  http://127.0.0.1:8795 snap-49882120.bin`): 187 steps, 343.1 s of core
  time (1.8 s a 4 MiB step, the host's SQLite included), root ok, a DO
  SQLite file of 2,524,491,776 B. The box restarted halfway (workerd
  killed): the DO came back at its last committed step, next =
  360,709,026, and the same command finished the import from there.
- **Blocks after a snapshot, every check on.** x86: blocks
  49,882,121..160 after the 49,882,120 snapshot (Z and R lines,
  `tests/cf/fetch_blocks.mjs`), 40 of 40 all ok, fin=ok, 2,701 us a block;
  per block 16.0 pg_get, 28.4 pg_put (11.7 KB), of them 21.9 trie rows
  (12.1 KB) and 3.3 slots. wasm: the same 40 blocks, all ok, fin=ok,
  22.65 ms of CPU a block at the median, 68.6 ms at p99, 30.9 rows written
  and 18.6 read a block.
- **Live, no witnesses.** The fresh snapshot imported into a SQLite file,
  then the core built with the block-only ingest
  (`CF_INGEST='src-tl/cf/badring.tl src-tl/cf/ingest.tl'`:
  eth_getBlockByNumber with full transactions and
  consensus_getFinalization only) under `full_host.mjs --live` against
  https://rpc.tempo.xyz: the snapshot of 51,970,605 imported, then 2,400 s of following
  from 51,970,606: 11,175 blocks to 51,981,780, every one ok (state root,
  receipts root, bloom, gas, header, body, senders) with its certificate
  verified (fin_ok 11,175), 0 bad, 0 rollbacks, 0 fetch errors, 33,027
  upstream calls (74 MB). It closed the snapshot's gap (the head was
  51,977,425 at 03:51 UTC, 6,820 blocks past it) at about 16 blocks a
  second net and was at the head from 03:57 UTC on: the last 34 one-minute
  samples all lag 0 blocks behind rpc.tempo.xyz's head, 660 to 983 ms
  behind each block's timestamp. Step CPU p99 233.7 ms, the longest
  857 ms; SQLite at the end 16.5 M rows, a 3,732,893,696-byte file
  (911,351 pages, none free).
- **Committing every few blocks** (`cf/pg_defer.tl`: puts and deletes
  buffered in wasm memory, the last value per key, written once at the
  ingest's commit; `cfp_flush_due()` when half full): 400 current blocks
  (51,981,781..51,982,180) over that database (`full_host.mjs --lines
  --defer K`), all ok: a commit every block 45.1 rows written a block and
  25.2 ms of CPU (median), every 8 blocks 26.7 rows, every 64 blocks 14.3
  rows and 22.2 ms; 12.5 rows read a block. A reboot re-executes the
  blocks since the last commit (the gate restarts every 37 steps).
- **Memory** (`#mem`). After the 49.88M run the heap ended at
  87,175,168 B (83.1 MiB) and the arena used 23.9 MiB; after the live run
  (a 116 MiB build, before the write-back table) 89,403,392 B (85.3 MiB)
  and 24.5 MiB. The write-back table adds 3.8 MiB of heap, so the 120 MiB
  default (28 MiB arena) leaves about 3 MiB of heap and 3.5 MiB of arena.
- **Gate.** `sh tests/cf/full_replay.sh` (cf_full in scripts/test.sh): the
  3840 vector snapshot and blocks 3841..4260, all ok; again with 997-byte
  events sent twice and a fresh instance every 3 steps (140 reboots); a
  commit every 16 blocks with a restart every 37 steps; and a flipped slot
  byte refused.

Limits, measured against Cloudflare's: a DO holds 10 GB and mainnet's
state is 2.5 to 3.7 GB of SQLite; an import step is one 4 MiB event, 0.5 to 4 s of
CPU, far under a request's 30 s; 120 MiB of wasm leaves about 8 MB of the
isolate's 128 MB for JavaScript, so a snap-upload request carries one
4 MiB event. Rows written cost: the import about 16.5 M rows once (about
$16.5 at $1 a million); following, 45.1 rows a block committing every
block and 14.3 every 64 (est. 7.2 M and 2.3 M a day at 160,000 blocks a
day: about $7 and $2.3 a day past the included 50 M a month).

Not yet: a deploy (the lead deploys); a block that writes more than 8,192
accounts or 16,384 slots halts (the wasm store's pinned limits); the parallel snapshot import (one DO, one step
at a time: about 4 to 6 minutes of CPU for 870 MB).

The store's caches were then cut to 20 MiB (store_cfg_wasm.tl: slots
32,768, trie rows 4,096, journal 3 MiB, 16,384 slots a block) to leave room
for the JSON-RPC: over the same 400 blocks (committing every 64) 27.35 ms of
CPU a block against 27.51, the same 14.3 rows written, and the heap at boot
70,385,664 B against 81,920,000. The 49,882,120 snapshot imports in 1,331
commits with 102.6 s of CPU (137.7 ms a MiB), root ok, a 2.53 GB SQLite
file, and its next 40 blocks all ok.

## The JSON-RPC (rpc branch)

The node answers JSON-RPC itself, from the blocks it executed and checked
and from its own state: tempolang's node RPC (node/rpc*.tl, the x86
follower's: eth_blockNumber, eth_getBlockByNumber / ByHash, eth_getBalance,
eth_call, eth_getCode, eth_getStorageAt, eth_getTransactionCount, receipts,
logs and the rest) linked into the core, not a new call path.

- **Build.** `scripts/cf-tlc.sh` with CF_NODE_RPC=1 keeps the RPC files as the
  validator builds link them (no tracing: node/rpc_trace_none.tl,
  src-tl/cf/rpc_notrace.tl) and links src-tl/cf/rpc.tl (prefix tfr_) in
  src-tl/cf/norpc.tl's place; CF_PLAN picks the planner. tempolang sizes the
  RPC's tables and mappings for wasm-tf builds (ring, hash tables, log
  dictionary, cache, eth_call buffers, filters, response buffer, a 16-slot
  mempool). `scripts/cf-rpc-core.sh` builds a full-state core with it:
  the follower over the cf store (STATE_FILES=cf, src-tl/cf/pg_wasm.tl as
  the store's device glue: the pg_* imports) with src-tl/cf/plan_lines.tl,
  a planner that fetches nothing (its blocks come as "#lines" feeds), for
  the gates; a fetching full-state core links its own planner with
  CF_NODE_RPC=1 and calls `tfr_rpc` and `tfr_flush`.
- **Where each answer comes from.** The RPC event (kind 4) is answered in
  the same step by node/rpc.tl's rpc_handle (`tfr_rpc`, from the planner's
  RPC handler for any method it does not answer itself; batches too).
  Blocks, transactions, receipts and logs come from the RPC's block store,
  fed by every block the follower imports (rpc_after_block: the raw block,
  receipts and logs as executed). State methods and eth_call read the head's
  state through node/iface.tl (the cf store over the DO's SQLite) at the
  head only; an older block answers -32000 "historical state unavailable",
  as tempolang's follower does. eth_getBalance is Tempo's constant
  NATIVE_BALANCE_PLACEHOLDER for every address and block, as the Rust node
  answers.
- **Blocks in SQLite.** Each block's RPC record (raw block, receipts, raw
  log lists, certificate) is written to pg table 7 in the step that
  imported it (`tfr_flush` before the step's pg_sync), in rows of at most
  1 MiB, the last 4,096 blocks kept (about 37 minutes at 0.54 s a block, est.),
  and read back into the ring when an instance boots (`tfr_boot`, which also
  sets the head's env from the newest block, so eth_call answers before the
  next import). A reorg deletes the stored blocks from its height up. The
  ring in wasm memory is 8 MiB, and a block whose record is over a quarter
  of it (2 MiB) is not kept (node/rpc_store.tl rs_alloc).
- **Routing.** worker.js already sends every method the edge does not
  answer to the Chain DO; scripts/deploy.sh now writes
  TF_REPLICA_METHODS empty (overridable), so eth_getBalance, eth_getCode,
  eth_getStorageAt and eth_call reach the Chain DO even when R2 is bound.
- **Memory** (wasm-tf, `node tests/cf/rpc_mem.mjs CORE LINES`: where the heap ends
  after a feed, the same core built with CF_NODE_RPC=1 and without):
  tempolang's compact wasm-tf profile (a 2 MiB block ring, 1 MiB responses,
  128 KiB eth_call buffers, a 4-slot pool, no encoder staging) makes the
  RPC 8.16 MiB at boot and 9.76 MiB once eth_calls have run (from 29.25 and
  36.0 MiB with the first sizing, 426.5 MiB of statics with none). In lane
  C's full-state core (scripts/cf-full-core.sh, measured at CF_MEM_MIB=130
  under tests/cf/full_host.mjs): heap end 91,172,864 bytes without the RPC
  and 100,876,288 with it (+9.25 MiB), arena +0.7 MiB. With the store's
  caches at 20 MiB (lane C's 300342f) it fits the core's 120 MiB (28 MiB
  arena): over the 49,882,120 snapshot and 40 blocks, heap end 79,638,528
  without the RPC and 89,341,952 with it (+9.25 MiB), below the arena's
  start at 96,468,992 (with the block ingest as deployed, below: "The
  deployed core").
- **The full-state core's hooks.** CF_NODE_RPC=1 CF_RPC=src-tl/cf/rpc_full.tl
  with its CF_AFTER tail (cf-tlc.sh swaps norpc.tl for rpc.tl there);
  step_full.tl calls `tfr_boot()` after the follower starts and `tfr_flush()`
  before each commit's pg_sync (both no-ops in norpc.tl).

### What is real (rpc branch)

Requests made by `node tests/cf/rpc_compare.mjs gen --block N` (eth_blockNumber,
eth_chainId, eth_getBlockByNumber false and true for N and the blocks below
it, and per address those blocks touched eth_getBalance,
eth_getTransactionCount, eth_getCode, eth_getStorageAt and TIP-20 name,
symbol, decimals, currency, totalSupply and balanceOf on the tokens they
called), compared by `rpc_compare.mjs cmp` with https://rpc.tempo.xyz at the
same block (results after JSON normalization, errors by code):

| Node | Block | Matches |
|---|---|---|
| x86 cf follower, the 781 MB TLSNAP02 of block 49,882,120 imported (47 s), blocks to 49,882,160 | 49,882,160 | 286 of 286 (eth_call 112, eth_getBlockByNumber 80) |
| the same, a smaller set | 49,882,160 | 136 of 136 |
| x86 cf follower, the 3840 TLSNAP02 and blocks 3841..4260 | 4,260 | 59 of 59 |
| the wasm core (cf-rpc-core.sh), mainnet genesis and blocks 1..39, under rpc_host.mjs | 39 | 92 of 92, and 92 of 92 from a fresh instance over the same tables |
| the same core under host/worker.js in local workerd (wrangler 4.169.1 dev), blocks fed through /_tf/rpc, requests at / | 39 | 92 of 92 (x-tf-source: chain), and 92 of 92 after /_tf/restart |
| lane C's full-state core with the RPC (merge on branch laneD-int-C), its full_host.mjs (pages in node:sqlite), the 3840 snapshot as "#snap" events and 420 blocks | 4,260 | 59 of 59; 59 of 59 from a fresh instance; 59 of 59 with a commit every 16 blocks and a restart every 37 steps |
| lane C's full-state core with the RPC at its 120 MiB (store caches at 20 MiB), the 781 MB snapshot of block 49,882,120 as "#snap" events (102 s), blocks to 49,882,160 with deferred commits (--defer 64) | 49,882,160 | 286 of 286 (eth_call 112/112); RPC step CPU median 0.054 ms, max 5.24 ms |
| the deployed core (scripts/cf-full-rpc-core.sh, 120 MiB), the same feed (tests/cf/full_rpc_replay.sh) | 4,260 | 59 of 59, after a restart and with deferred commits and restarts |
| the deployed core, the 781 MB TLSNAP02 of block 49,882,120 imported as "#snap" events, blocks to 49,882,160 | 49,882,160 | 286 of 286 (eth_call 112) |
| the deployed core after 600 s live on mainnet (below), a fresh instance over its pages | 51,994,031 | 142 of 142 (eth_getBlockByNumber 34, eth_call 54) |

The offline gate (`sh tests/cf/rpc_replay.sh`, cf_rpc in scripts/test.sh, 11 s)
runs the wasm and x86 rows at 39 and 4,260 against the recorded answers
(tests/cf/fixtures/rpc_*); a changed field in a recorded answer fails it.
RPC steps in the wasm core under rpc_host.mjs (node 24, the shared box):
median 0.05 to 0.09 ms, the slowest 3.7 to 16 ms, over 92 requests.

Not yet: state at older blocks; the edge's R2 cache of immutable answers
(the core writes no rpc/ keys); eth_sendRawTransaction stays the edge's
forward to TF_UPSTREAM_RPC.

### The deployed core: full state, block ingest and JSON-RPC

`scripts/cf-full-rpc-core.sh` (`target/cf/full-rpc.wasm`) is
scripts/cf-full-core.sh with `CF_NODE_RPC=1 CF_RPC=src-tl/cf/rpc_full.tl
CF_INGEST="src-tl/cf/badring.tl src-tl/cf/ingest.tl"`: one Chain DO core
that follows mainnet from its own SQLite state with every check on and
answers the JSON-RPC at its head. The ingest writes the RPC's records
(`tfr_flush`) before each commit's pg_sync and commits at least every 256
blocks (the RPC's queue); step_full.tl reads them back at boot
(`tfr_boot`); `eth_blockNumber` is the store's head. Its store format is
the full-state core's: the same tables 1..6 and 8, plus the RPC's table 7,
so a chain that ran the core without the RPC continues from its pages.

- **Memory.** 120 MiB declared (1,920 pages, min = max), the arena 28 MiB
  (it starts at 96,468,992). The store's caches at 20 MiB
  (src-tl/cf/store_cfg_wasm.tl: slots 32,768, trie rows 4,096, a 3 MiB
  journal, 16,384 slots a block; the snapshot import commits at half of
  each pinned limit, 8,192 slots in 1,024 sets of 32) make room for the
  RPC's 9.25 MiB. Where the heap ends (`#mem`, under
  tests/cf/full_host.mjs): without the RPC 93,401,088 B with the old
  caches and 81,866,752 with these (400 blocks over a mainnet database);
  with the RPC 90,423,296 after the same 400 blocks and after 600 s live,
  91,570,176 after the 49,882,120 snapshot import, 40 blocks and 286
  requests (eth_call included): at least 4.67 MiB of heap left. The arena
  ends at most at 122,327,840 (3.34 MiB left).
- **Throughput** (tests/cf/full_host.mjs --lines, the 400 blocks
  51,981,781..51,982,180 over a copy of a database at 51,981,780, ms of
  core CPU a block on average, commit every block / every 64): old caches
  without the RPC 25.59 / 24.97, the 20 MiB caches 25.22 / 25.56, with the
  RPC 26.35 / 25.40; rows read 12.5 a block in all; rows written 45.1 /
  14.3 without the RPC, 48.1 / 16.2 with it (its table 7 records).
- **Live** (`node tests/cf/full_host.mjs target/cf/full-rpc.wasm --db
  <copy of the database at 51,981,780> --keep --live 600 --cfg
  'rpc=https://rpc.tempo.xyz\npoll_ms=250\ncommit_blocks=64'`): 12,298
  blocks 51,981,781..51,994,078 in 600 s, every one ok with its
  certificate, 0 bad, 0 fetch errors, 0 rollbacks, at the head (lag 0
  blocks, 639 to 797 ms behind the block's timestamp) in the samples from 06:18 UTC on;
  step CPU median 23.4 ms, p99 902 ms (32-block steps while catching up).
  Then a fresh instance over those pages answered 142 of 142 requests like
  rpc.tempo.xyz at its committed head 51,994,031, and the same core
  followed on for 90 s from there (re-executing the 47 blocks after the
  last commit) to 51,994,361, lag 0.
- **Gates.** `sh tests/cf/full_rpc_replay.sh` (cf_full_rpc in
  scripts/test.sh); the store DST runs at these sizes too
  (tests/cf_store/run.sh's dstw).


## State history and the full JSON-RPC (hist branch)

The node answers every state method at any block since it started
recording, not only at its head, from its own execution: every block is
still executed and checked (state root, receipts root, bloom, gas) and
nothing comes from upstream but blocks and finalization certificates. No
eth_getProof, prestate, trace or debug_* call is made to upstream.

- **Recording** (`src-tl/cf/hist.tl`, prefix hs_). cs_commit writes each
  block's changed account and slot rows; `src-tl/cf/pg_defer.tl` calls
  hs_note before each such put or delete, which reads the row's value
  before the block (through the write-back table, so the previous block's
  value even when it is not flushed) and keeps (key, block, old value) in a
  1 MiB buffer in wasm memory, unless unchanged. At each pg_sync the buffer
  goes to the pages packed per key: one row per key and commit window
  (table 9 accounts, table 10 slots; key = the store's key | first block,
  value = (block, length, old value) per change), so a key the 64 blocks of
  a window all write costs one row. A full buffer is written at once and
  the step syncs (ov_wt); the ingest commits early at half full (hs_due).
  Table 9 key `lo` is the first block the history answers: the snapshot's
  block, or the head of a store that ran without it.
- **Reading.** node/rpc.tl's rh_goto (an older block for eth_getBalance,
  eth_getTransactionCount, eth_getCode, eth_getStorageAt, eth_call,
  eth_estimateGas, eth_createAccessList, eth_getAccount, eth_getAccountInfo)
  calls the proof seam's pf_goto (`src-tl/cf/rpc_proof_cf.tl`), which sets
  the view (hs_goto) and empties the store's account and slot caches. While
  it is set, pg_get of an account or slot answers its value after block B:
  the first recorded change after B carries it, found with one new host
  import, `tf.pg_seek` (an ordered read: the row at or before key|B, then
  the next), then in the unflushed buffer; a key with no change after B has
  its current value. Incarnations make destroyed accounts' slots answer
  right (their rows are never deleted). rh_home goes back to the head after
  each request. No window: pf_window is 2^62.
- **Every block kept** (`src-tl/cf/rpc.tl`). Table 7 keeps every block's
  RPC record (TFR_KEEP 2^40) and table 11 indexes block hashes and
  transaction hashes. A block, block hash or transaction the 2 MiB ring
  does not hold loads back on a miss while a request runs (tempolang's new
  rs_fetch / rs_fetch_hash / rs_fetch_tx seams in rs_slot, rs_by_hash and
  rs_tx_by_hash; `tfr_fetch`), filed without moving the head; blocks still
  queued for tfr_flush are written into the write-back table first, so the
  ring's eviction never loses one, and the head's slot is never taken.
- **Logs.** tempolang's rs_fill copied a block's receipt logs only when the
  encoder staging was mapped, which a wasm-tf core never maps, so every
  deployed core answered receipts with no logs, a zero bloom and
  eth_getLogs []. Fixed in tempolang (rs_fill copies from the kept lists).
- **More methods** (`src-tl/cf/rpc_sink_cf.tl`, in node/rpc_sink_none.tl's
  place with CF_NODE_RPC=1): web3_clientVersion, net_listening,
  net_peerCount, eth_accounts, eth_hashrate, eth_protocolVersion,
  eth_coinbase and eth_mining (-32603 "unimplemented", as the reference),
  eth_getRawTransactionByHash and ...ByBlockNumberAndIndex /
  ...ByBlockHashAndIndex, eth_getAccount and eth_getAccountInfo (the
  store's record, with its storage root, at any block). The edge adds
  eth_getStorageValues (one batch of eth_getStorageAt to the Chain DO) and
  forwards eth_sendRawTransactionSync like eth_sendRawTransaction.
- **Edge cache** (host/worker.js edgeCache): answers that cannot change
  (a block, transaction, receipt or log range by number or hash, state at
  an explicit block number or hash) are kept per colo in the Cache API and
  answered there next time; tags and missing block arguments never are.
  Every answer carries server-timing (edge, Durable Object call, the step's
  rows and whether the alarm loop was running); `/_tf/edge-where` gives the
  edge's and the object's colos and their round trip.

### What is real (hist branch)

Live: worker tempoflare-hist, chain hist2, the core of `scripts/cf-full-rpc-core.sh`
on this branch (120 MiB, 1,920 pages), the 51,970,605 TLSNAP02 imported with
`snap-upload.sh` (state root ok), then following mainnet from 51,970,606
with commit_blocks=64; tf_status hist_lo 51,970,605.

| What | Number | Command |
|---|---|---|
| state, blocks, receipts and logs at sampled older blocks, against rpc.tempo.xyz | 1,506 of 1,506 over 40 blocks drawn from [51,970,606, 51,974,651] (eth_call 324/324, eth_estimateGas 47/47, eth_createAccessList 47/47, eth_getBalance, eth_getTransactionCount, eth_getCode and eth_getStorageAt 71/71 each, eth_getLogs 142/142, blocks by number and hash 80/80 each, receipts, raw forms, transactions by hash and index 17/17 each); the node's head 30 of 30. An earlier run: 899 of 899 over 20 blocks, head 50 of 50 | `node tests/cf/rpc_diff.mjs https://tempoflare-hist.gakonst.workers.dev --samples 40 --seed 11` (and `--samples 20 --seed 7`) |
| method coverage | 63 of the 77 methods rpc.tempo.xyz serves (48 before this branch); missing: debug_trace* (4), trace_* (8), eth_simulateV1, eth_callMany | `node tests/cf/rpc_coverage.mjs URL` |
| offline, the 3840 snapshot and blocks to 4260 | 125 of 125 at blocks 3,900 to 4,259 (commit every block, and every 16 with a restart every 37 steps) | `sh tests/cf/hist_replay.sh` (gate cf_hist) |
| offline, 400 mainnet blocks 51,981,781..51,982,180 over a 51,981,780 database, commit every 64 | 26 of 26 (receipts, raw receipts, logs, eth_call, nonces at 5 older blocks); before the logs fix eth_getLogs answered [] where rpc.tempo.xyz has 64 logs | `node tests/cf/full_host.mjs CORE --db COPY --keep --lines b51981781_400.txt --defer 64 --reqs ... ` then `rpc_compare.mjs cmp` |
| rows written a block (same 400 blocks) | 21.3 with history, 16.2 without (+3.6 history rows, +1.5 hash index rows) | same, full_host's rows_written_per_block |
| history and index bytes (key + value) a block | table 9 519 B, table 10 351 B, table 11 62 B; table 7 (blocks) 1,782 B | same, its sqlite table sizes / 400 |
| database file growth a block | 4,782 B with history and every block kept, 3,390 B without | same, db_file_bytes against the 3,732,893,696 B copy |
| live database growth | databaseSize 3,842,060,288 B at 51,971,119 and 3,850,072,064 B at 51,972,795: 4.78 KB a block | /status host.db_bytes |
| RPC step CPU | median 0.15 to 0.39 ms, p99 2.5 to 10 ms | full_host's rpc line |
| memory | heap ends at 92,614,656 B (arena starts 96,468,992), arena at 121,012,352 of 125,829,120 | full_host's mem line |

At 4.78 KB a block and about 160,000 blocks a day (est.) the database grows
about 0.77 GB a day (est.): from 3.84 GB the 10 GB limit is about 8 days of
history away (est.). The next step is spilling closed history windows and
old block records to archive Durable Objects (below, "Open").

Latency from the hosted machine (`node tests/cf/rpc_latency.mjs URL 15`,
one kept-alive connection, during catch-up with the alarm loop running): p50
50 to 69 ms total for eth_blockNumber, eth_getBlockByNumber, eth_getBalance,
eth_call and the same at a block 300 below the head, of which the edge's
Durable Object call is 35 to 50 ms (edge SEA or LAX, object in SJC:
`/_tf/edge-where`, 13 to 20 ms round trip with nothing queued); p99 up to
1.8 to 2.3 s, a request waiting behind a catch-up step of several blocks and
its commit. A repeated immutable request answers from the edge isolate in
13 to 15 ms p50. A fresh connection from that machine costs 525 ms of TCP
connect and 300 ms of TLS through its egress proxy for any host
(rpc.tempo.xyz too): the ~700 ms seen there was the client's connection
set-up, not the node (tempoflare-full measured 47 to 76 ms p50 with a kept
connection, rpc.tempo.xyz 82 to 97 ms).

Open: debug_trace* and trace_* (tempolang's tracer needs its capture ring
and 32 MiB of staging; the core has about 3.7 MiB of heap left, so tracing
needs its own object: a replica fed by the diff log that runs a tracing
build over the same history); eth_getProof answers unavailable (the store
keeps only the head's trie); eth_simulateV1 and eth_callMany; archive
objects for history older than the database can hold; the Cache API path
only helps on a custom domain.
