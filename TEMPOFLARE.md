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

## Status

See "What is real" below, updated as each piece lands with the command that
proves it.

## What is real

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

Not done: the wasm build of the store (it calls only the pg_* imports and
keccak, so it should link over the host's world unchanged), a batched
pg_get (the block's keys are known only as it executes; 4,655 gets a
synthetic block, 0 on early mainnet), mainnet's big TLSNAP02, and trie rows
written per block (10,013 for 4,040 txs) cut further.
