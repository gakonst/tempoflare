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

## Status

See "What is real" below, updated as each piece lands with the command that
proves it.

## What is real
