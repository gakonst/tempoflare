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
