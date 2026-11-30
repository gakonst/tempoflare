# host/: tempoflare on Cloudflare

`worker.js` is the only JavaScript in tempoflare. It imports
`cloudflare:workers` and the core (`./core.wasm`, the tl0 node compiled by
tl0c's wasm target), nothing else, and hosts the core's step machine
(TEMPOFLARE.md, "The host ABI" and "The ABI in detail") in three places:

| Piece | What it does |
|---|---|
| Edge Worker (`export default`) | JSON-RPC ingress. Answers immutable reads from R2 key `rpc/<method>/<params JSON>` without waking a DO, serves `GET /blob/<key>`, sends `TF_REPLICA_METHODS` to the Replica DO of the caller's continent, `eth_sendRawTransaction` to `TF_UPSTREAM_RPC`, the rest to the Chain DO. Batches are split and joined. |
| `Chain` DO | The single writer. Owns the core instance, its SQLite pages and its alarm. Each event (alarm `TICK`, `FETCHED`, `BLOB`, `RPC`) is one step inside `transactionSync`; the step's actions run after it committed. Ships the diff log to R2. |
| `Replica` DO | Read mode. Boots once from `snap/latest`, applies `diff/<applied + 1>`... before each read, runs the same module with `role=replica` (its writes trap). |

## One step

```mermaid
sequenceDiagram
    participant E as event (alarm, fetch, R2, RPC)
    participant H as Chain DO (worker.js)
    participant W as core (wasm)
    participant S as DO SQLite
    E->>H: payload
    H->>W: copy to tf_in(), tf_step(kind, len)
    Note over H,S: inside ctx.storage.transactionSync
    W->>H: pg_get / pg_put / pg_del (sync)
    H->>S: SELECT / INSERT / DELETE in table pg
    W->>H: pg_sync (commit point; no write after it)
    W-->>H: action length
    H->>H: decode actions (checked), diff to tf_outbox
    Note over H,S: commit (or roll back: no write lands, no action runs, instance dropped)
    H->>E: FETCH, BLOB_PUT, BLOB_GET, REPLY, ALARM (at most once)
```

What the host guarantees, and what it leaves to the core:

- A step never half-applies. A trap, `halt`, broken limit, write after
  `pg_sync`, write with no `pg_sync` or malformed action list throws inside
  `transactionSync`: SQLite rolls back, the actions are dropped with it, and
  the instance is dropped (its memory may hold what was rolled back; the
  next step boots it again, into the same host-owned memory when the core
  imports `tf.memory`).
- Actions run only after the commit, in record order, and at most once: an
  eviction can lose any of them, and more than `TF_FETCH_MAX` fetches in
  flight are dropped. An alarm is always armed (the core's `ALARM`, or
  `TF_ALARM_FLOOR_MS` after a TICK that set none), so the core gets a TICK
  and re-derives from its pages what it still waits for.
- `FETCHED` and `BLOB` echo the url or key, so the core can match them, and
  can arrive twice, in any order or never. Making each idempotent is the
  core's job (the toy applies block n only when it is height + 1); the host
  never retries a step and runs one at a time.
- The diff log never loses a commit: each writing step's diff goes into
  `tf_outbox` in the step's own transaction, and leaves it only after R2
  acknowledged the batch that holds it.

## Storage layout

| Where | What |
|---|---|
| SQLite `pg (t, k, v)`, WITHOUT ROWID | the core's pages: table id 0..15, key, value |
| SQLite `tf_meta (k, v)` | `seq` (last commit), `ship_end` (the batch being shipped), `applied` (replica) |
| SQLite `tf_outbox (seq, part, d)` | diff records not yet in R2, in parts of 1 MiB |
| R2 `diff/<seq hex16>` | a batch of diff records seq.. (TFD1, u64 seq, u32 len, writes) |
| R2 `snap/<seq hex16>/<part>`, `snap/latest` | a snapshot and its manifest |
| R2 `rpc/<method>/<params>` | immutable JSON-RPC results the core wrote with `BLOB_PUT` |

## Run it

```sh
scripts/cf-dev.sh                   # wrangler dev on :8787 with the toy core
node tests/cf/e2e.mjs               # the end-to-end test (about 15 s)
node tests/cf/bench.mjs             # host costs inside workerd (about 60 s)
sh tests/cf/run.sh                  # the tl0 side: ABI constants, DST, canaries
```

wrangler is fetched by npx at a pinned version (4.169.1) and is never a
dependency of the tree. Until tl0c's wasm target lands, the core is
`tests/cf/toycore.mjs`: a toy follower assembled with `tests/cf/wasm.mjs`
(a 200-line wasm writer on node built-ins), the same follower as
`src-tl/cf/toy.tl` in the DST. `TF_CORE=path scripts/cf-dev.sh` runs any
other core.

Admin routes (`TF_ADMIN=1`, set only by cf-dev.sh): `/_tf/stats`,
`/_tf/rpc` (straight to the Chain DO), `/_tf/tick`, `/_tf/loop?n=`,
`/_tf/sqlbench?mode=one|each|auto&n=`, `/_tf/r2bench?n=&size=`,
`/_tf/snapshot`, `/_tf/replica/stats?name=`.

## Deploy

```sh
cp path/to/core.wasm host/ && npx wrangler@4.169.1 deploy --config host/wrangler.toml
```

`wrangler.toml` declares both DOs with `new_sqlite_classes` (migration v1),
the R2 binding `BLOBS` (bucket `tempoflare-blobs`) and the variables. `npx
wrangler@4.169.1 deploy --dry-run` on it passes (31.36 KiB upload); nothing
has been deployed (no credentials here).
