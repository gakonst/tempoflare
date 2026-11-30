# tempoflare

A Tempo node native to Cloudflare. It is tempolang, the same checked tl0
node, compiled by the same self-hosted compiler to a new target,
WebAssembly. A thin host runs it in Workers and Durable Objects, with R2 for
blocks and snapshots.

This tree starts as a copy of tempoxyz/tempolang at 552c9aef (its
README.md, docs/ and src-tl/ are tempolang's). tempoflare's own pieces are:

| Path | What |
|---|---|
| `src-tl/tl0c/wasm*.tl`, `src-tl/wasm/` | tl0c's WebAssembly backend: a syntax-directed generator next to gen.tl's x86-64, plus the module writer (the counterpart of elf.tl) |
| `src-tl/cf/` | the node's Cloudflare world: the host ABI as a tl0 `world`, the step machine (functional core), and the store over the host's pages |
| `host/` | `worker.js`, the only JavaScript, importing nothing but `cloudflare:workers`, and `wrangler.toml` |
| `tests/wasm/`, `tests/cf/` | wasm-vs-x86-vs-interpreter differential tests and the host DST |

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

## Status

See "What is real" below, updated as each piece lands with the command that
proves it.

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
