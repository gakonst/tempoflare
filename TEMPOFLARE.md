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
  caller sees a short buffer as `ret > vcap`.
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
  transaction; the host ships it to R2 as `diff/<seq, 16 hex digits>` and
  deletes it from the outbox once R2 acknowledged it (an outbox, so an
  eviction delays a diff but never loses one). A diff is `TFD1`, u64 seq,
  then per write `[u8 op: 1 put, 2 del][u32 table][u32 klen][key][u32
  vlen][val]` (vlen 0 and no val for a delete). A Replica DO applies them in
  seq order on top of the snapshot `snap/<seq>` named by `snap/latest`.
- **Immutable reads at the edge.** The edge answers a JSON-RPC request from
  R2 key `rpc/<method>/<params as JSON.stringify>` when it exists, without
  waking a DO; the core writes those keys with `BLOB_PUT` for what can never
  change (a finalized block by number, a receipt by hash). `GET /blob/<key>`
  serves any R2 object with an immutable cache header.
- **Config.** `tf_init` gets the bytes of the `TF_CONFIG` variable
  (`key=value` lines) at `tf_in()`; it returns 0, or the host halts.
  A replica runs the same module with `role=replica`; its `pg_put` and
  `pg_del` trap.
- **The module.** Workers refuse to compile wasm from bytes at run time, so
  worker.js imports the core as `./core.wasm` (a CompiledWasm module rule):
  the only imports are `cloudflare:workers` and the core itself.

## Status

See "What is real" below, updated as each piece lands with the command that
proves it.

## What is real
