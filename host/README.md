# host/: tempoflare on Cloudflare

`worker.js` is the only JavaScript in tempoflare. It imports
`cloudflare:workers`, `cloudflare:sockets` (the Peer DO's outbound TCP), the
core (`./core.wasm`, the tl0 node compiled by tl0c's wasm target) and
tempolang's p2p_fetch (`./p2p.wasm`), nothing else, and hosts the core's step machine
(README.md, "The host ABI" and "The ABI in detail") in three places:

| Piece | What it does |
|---|---|
| Edge Worker (`export default`) | JSON-RPC ingress. Answers immutable reads from R2 key `rpc/<method>/<params JSON>` without waking a DO, serves `GET /blob/<key>`, sends `TF_REPLICA_METHODS` to the Replica DO of the caller's continent when R2 is bound (scripts/deploy.sh sets none: the Chain DO answers them), `eth_sendRawTransaction` to `TF_UPSTREAM_RPC`, the rest to the Chain DO. Batches are split and joined. |
| `Chain` DO | The single writer. Owns the core instance, its SQLite pages and its alarm. Each event (alarm `TICK`, `FETCHED`, `BLOB`, `RPC`) is one step inside `transactionSync`; the step's actions run after it committed. Ships the diff log to R2. |
| `Replica` DO | Read mode. Boots once from `snap/latest`, applies `diff/<applied + 1>`... before each read, runs the same module with `role=replica` (its writes trap). |
| `Peer` DO | TF_P2P=1, in its own worker `<name>-peer`: runs tempolang's p2p_fetch (`./p2p.wasm`, scripts/cf-p2p-core.sh) with its syscalls on `cloudflare:sockets` (JSPI), and hands the Chain DO each block that came with its own certificate as a `#p2p` RPC step (`p2pIn`). docs/P2P.md. |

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
`/_tf/snapshot`, `/_tf/replica/stats?name=`, `/_tf/finbench?k=&reps=` (the
ingest core's certificate check k times in one step, timed across I/O;
README.md, "The network identity").

## The alarm loop

One alarm drives the core for a budget, then re-arms: it TICKs, runs the
answers to that TICK's fetches as FETCHED steps as they arrive, and TICKs
again whenever the core's `ALARM` is due (sleeping until then when that
is inside the budget), so one invocation follows many blocks. The budget is
`TF_ALARM_BUDGET_MS` of wall time (default 20,000; it bounds CPU time too,
under the 30 s a DO invocation gets by default) and `TF_ALARM_FETCHES`
fetches started (default 1,000; each is a subrequest of the invocation).
Once spent, new `FETCH`es are dropped (at most once: the core re-issues on
its next TICK), the last answers get the fetch timeout plus 5 s, and the
alarm is set to the core's `ALARM`, or `TF_ALARM_FLOOR_MS` ahead when it
set none or a step rolled back. Steps stay one at a time inside
`transactionSync`, with the rollback and at-most-once rules above.

## Routes

| Route | What |
|---|---|
| `POST /` | JSON-RPC (one or a batch of up to 100), routed as in the table above |
| `GET /status` | the core's `tf_status` (one RPC step on the Chain DO) with `height` as a number, upstream's latest and finalized heights (one batched request to `TF_RPC`), `lag_finalized` and `lag_latest`, and the host's stats (steps, rollbacks, last error, TICKs, fetches, budget drops, the last alarm's ticks, steps, fetches and ms) |
| `GET /` | the homepage (host/ui, below) when the worker has its `ASSETS` binding; else one line of text |
| `GET /blocks?since=N` | the block probe (below): the Chain DO's last blocks past N with what each cost on Cloudflare, read-only, no admin token, no step |
| `GET /blob/<key>` | an R2 object (only with R2) |
| `GET /_tf/blocks` | public, read-only: the last per-block timing records (below) |
| `/_tf/p2p` | admin: the Peer DO's counters, sockets, probe, peer scores and logs; `times=1` its per-block timings `[n, timestamp, rpc, p2p, fed, rpcu]`, `forget=1`, `restart=1`, `abort=1` |
| `/_tf/*` | admin (all but `GET /_tf/blocks`): `TF_ADMIN=1` (dev) or header `x-tf-admin` equal to the secret `TF_ADMIN_TOKEN`; also `/_tf/pause` (no more alarms), `/_tf/resume`, `/_tf/reset` (deletes every page; the core starts again from its config), `/_tf/clock?n=&mode=sql|js&p=` (does the DO's clock move inside synchronous work: docs/E2E.md); `?chain=<name>` picks another Chain DO |

## Per-block timing: /status's e2e and GET /_tf/blocks

The Chain DO times every block it executes (host/worker.js, class E2E;
docs/E2E.md has the definitions and the measured numbers). GET /status
carries percentiles over the last 256 blocks as `e2e`, and
GET /_tf/blocks (public, read-only, CORS open, no admin token) the last
block records. Every time is in ms; every stamp is the DO's clock, which
Workers move only across I/O (docs/E2E.md, "The clock"). A field is null
while it is not known yet (a block not committed has no durable time).

```
GET /_tf/blocks?n=64&since=<block>     n at most 512; blocks after since
{
  "at": "2026-12-03T20:00:00.000Z",
  "chain": "e2e1",                     the Chain DO's name (TF_CHAIN)
  "head": 52084533,                    the last block executed
  "uncommitted": 12,                   blocks executed since the last commit
  "blocks": [                          oldest first
    {
      "n": 52084533, "hash": "0x...", "txs": 1,
      "ok": true, "bad": [],           bad: the checks that failed (state, rcpt, fin, ...)
      "seen_at": "...Z",               the first answer that carried its payload
      "recv_at": "...Z",               the answer that carried it with its certificate
      "step": { "kind": "fetched", "blocks": 1, "index": 0 },   the step that executed it: its blocks, this one's place
      "ms": {
        "fetch": 41,                   FETCH action to the answer's last byte (pacer included)
        "upstream": 39,                the POST to the answer's headers
        "cert_wait": 0,                recv_at - seen_at (the payload came before its certificate)
        "queue": 0,                    answer in to the step's start
        "step": 12,                    the step's start to its end (decode, certificate, execute, roots; commit when it committed)
        "verified": 12,                seen_at to the step's end: executed and every check passed
        "batch_wait": 16950,           the step's end to the start of the step that committed it (0: its own step)
        "commit_step": 30,             that commit step, start to end
        "sync": 9,                     its end to storage.sync() resolving (replicated)
        "durable": 17001               seen_at to durable: its state committed in the DO
      },
      "fetch": { "bytes": 7310, "calls": 3, "parts": 1 },
      "reads": { "chain": { "gets": 14, "misses": 2, "bytes": 3120, "by_table": { "trie": 9, "slot": 4, "account": 1 } } },
      "commit": { "seq": 2253, "blocks": 64, "first": 52084470, "last": 52084533, "rows_written": 905, "by_table": { "trie": 610, "slot": 190, "account": 80, "rpc": 24, "ingest": 1 }, "durable": true },
      "chain_lag_ms": 589               the core's own (its clock at the step minus the block's timestamp)
    }
  ]
}

GET /status  ->  { ..., "import_us": <the last block's step in us>, "e2e": {
  "window": 256, "first": 52084278, "last_n": 52084533,
  "ms": { "<stage>": { "n": 256, "p50": 12, "p90": 15, "p99": 40, "max": 61 }, ... },
                                       stages: fetch upstream cert_wait queue step verified batch_wait commit_step sync durable
  "reads": { "gets": {...}, "misses": {...}, "bytes": {...} },          per block, same percentiles
  "commits": { "n": 4, "blocks": {...}, "rows_written": {...}, "rows_per_block": 14.1, "step_ms": {...}, "sync_ms": {...} },
  "uncommitted": 12,
  "last": { "n": 52084533, <its ms fields>, "step_ms": 12 },
  "counts": { "steps", "blocks", "commits", "probes", "probe_skips", "probe_errors", "rolled_back", "since" }
} }
```

`reads` is keyed by Durable Object (`chain` today), so shards can add
their own entries next to it. Records live in the DO's memory only: an
eviction or a deploy starts the ring again.

## The block probe and the homepage

`BlockProbe` (host/worker.js) wraps the Chain DO's `core.step` and counts,
for every block the core executes, what it cost on Cloudflare: the fetch the
step answered (host, calls, parts, bytes, status, 429 retries, ms from the
FETCH to its answer, pacing included), the step's `pg_get` (hits, bytes),
`pg_put`/`pg_del` and the rows SQLite reported, bytes in and out, the alarm
it ran in, the batch commit that made it durable, and every check's verdict
from the core's own `blk` log line. Fixed rings (256 blocks, 32 commits, 32
alarms, 2,048 samples a stage), nothing written to storage; a failure of the
probe is counted (`probe_errors`) and never touches a step.

The clock: Workers move `Date.now()` only when I/O completes. Measured on
Cloudflare (tempoflare-ui): a 0 ms timer after a 1 s import step read 0 ms,
and so did `ctx.storage.sync()` and `getAlarm()` after a block step that
wrote nothing; `storage.sync()` after a committing step does wait for real
I/O. So a committing step is timed from its start (the fetch's answer) to
`storage.sync()` resolving (the commit's durability included, 3 of 5
replicas), and any other block step by one GET of `TF_PROBE_URL`
(cloudflare.com/cdn-cgi/trace) started as it returns, minus the median round
trip of that GET (every 8th stamp issues a second GET, on a fresh clock, to
measure it). Each GET is a subrequest counted in the alarm's fetch budget;
at most 2 are in flight.

`GET /blocks` answers

| Field | What |
|---|---|
| `chain`, `colo`, `edge_colo` | the Chain DO's name, its colo (cdn-cgi/trace from the DO, once), the colo that served this request |
| `db_bytes`, `r2`, `replicas`, `commit_blocks` | `sql.databaseSize`, whether R2 is bound, replica DOs (0), `commit_blocks=` |
| `host` | the host's stats (steps, rollbacks, alarms, ticks, fetches, subrequests, calls, statuses, 429 retries, pacing) |
| `totals` | since this object started: steps by kind, blocks, bad, rollbacks, commits, pg_get/put/del, rows read and written, bytes in and out |
| `pending` | blocks executed since the last commit |
| `e2e` | `{window, ms: {fetch, step, verified, batch_wait, commit_step, durable}}`, each `{p50, p90, p99, max, n}` in ms (the names /status's `e2e.ms` uses) |
| `blocks[]` | `{n, hash, txs, ok, checks: {link, hdr, ..., fin, code}, lag_ms, t, alarm, src: {kind: "rpc", host, tag, status, bytes, ms, calls, parts, tries}, step: {k, in_b, out_b, gets, hits, get_b, puts, put_b, dels, rows_read, rows_written, wrote, ms}, commit, ms: {fetch, step, verified, batch_wait, commit_step, durable}}`; `step` is shared by the k blocks one step ran, `ms.step` is its time over k |
| `commits[]`, `alarms[]` | the last batch commits (`{seq, from, to, blocks, rows_written, puts, put_b, dels, step_ms}`) and alarms |

The stages: `fetch` the FETCH to its answer; `step` the wasm step that
decoded the block, verified its certificate, executed it, read its pages
and checked its roots (one synchronous step, so not split further);
`verified` the answer to the end of that step; `batch_wait` from there to
the commit step; `commit_step` the commit step and its durability;
`durable` the answer to durable. A block from a p2p peer would carry
`src.kind = "p2p"` and the homepage shows a peer DO in place of the fetch.

The homepage (`host/ui`, React on Tempo's product design system
`@tempoxyz/ds`) polls `/blocks` every second and `/status` every 5 s, reads
rpc.tempo.xyz's head from the browser, and every 10 s compares our
`eth_getBlockByNumber` at our head with rpc.tempo.xyz's field by field. It
shows our head against upstream's and the lag, the counters (verified since
import, bad blocks, rollbacks), the e2e stages (`/status`'s `e2e.ms` when
the host has it, else the probe's), each recent block's checks, and the
Cloudflare path of the latest (or a selected) block: the DO alarm, the
upstream subrequest, the wasm step and its checks, DO SQLite reads, the
batch commit and DO storage, with R2 and replicas when bound, replayed
stage by stage as blocks arrive. `sh scripts/ui-build.sh` builds it into
`host/ui/dist` (committed, so a deploy needs no npm); `scripts/deploy.sh
app` ships it as the worker's static assets (`[assets]`, binding `ASSETS`,
`run_worker_first`, so `POST /` stays JSON-RPC).

## Configuration (wrangler vars)

| Var | What |
|---|---|
| `TF_RPC` | upstream JSON-RPC: becomes `rpc=` in tf_init's config, and /status reads upstream's heads from it |
| `TF_START` | `start=`: the first height the core follows |
| `TF_CONFIG` | more `key=value` lines for tf_init (`role=` is appended by the host) |
| `TF_COMMIT_BLOCKS` (deploy.sh) | W, the blocks one commit batches: `deploy.sh app` adds `commit_blocks=W` to `TF_CONFIG` unless it names one; default 1 (every block durable in its own step: the lowest received-to-durable, docs/E2E.md) |
| `TF_CHAIN` | the Chain DO's name (`chain`); a new name starts a fresh chain |
| `TF_MEMORY_PAGES` | the core's `tf.memory` size in 64 KiB pages; deploy.sh reads it from the module |
| `TF_ALARM_BUDGET_MS`, `TF_ALARM_FETCHES` | one alarm's budget |
| `TF_PROBE_URL` | the GET that stamps a step's end (default https://www.cloudflare.com/cdn-cgi/trace, served by the PoP; docs/E2E.md) |
| `TF_P2P` | `1`: the Chain DO keeps the Peer DO (binding `PEER`) running from its alarm; the peer worker's vars: `TF_P2P_PEERS_URL` (https://peers.tempo.xyz) or `TF_P2P_PEERS`, `TF_P2P_NET`, `TF_P2P_GENESIS`, `TF_P2P_FORKS`, `TF_P2P_BATCH`, `TF_P2P_WATCH_MS` (the RPC watch, 100), `TF_P2P_EXPLORE` |
| `BLOBS` (R2 binding) | optional. Without it the chain keeps no diff log, `BLOB_PUT`s are dropped, `BLOB_GET`s answer absent, and immutable and replica reads go to the Chain DO. The stateless follower needs none. |

## Deploy

```sh
# on the x86-64 Linux box (the seed compiler), in the tree:
T=$(sh scripts/tree.sh) && cd "$T"
TF_ACCOUNT=<account id> sh scripts/deploy.sh app path/to/core.wasm   # or no core: the tl0 toy
# then, wherever `npx wrangler@4.169.1 login` is, in a copy of target/cf/deploy:
sh deploy.sh push .
# from anywhere:
sh scripts/deploy.sh check https://tempoflare.<subdomain>.workers.dev
node scripts/watch.mjs https://tempoflare.<subdomain>.workers.dev 30 10
```

`deploy.sh app` writes target/cf/deploy: worker.js, core.wasm, a
wrangler.toml (the worker `tempoflare` on workers.dev, account_id pinned so
wrangler never uses an account it cached, both DOs as
`new_sqlite_classes`, observability on, the vars above; R2 only with
`TF_R2=<bucket>`, a CPU limit only with `TF_CPU_MS`) and a copy of
itself. `push` deploys that directory, sets `TF_ADMIN_TOKEN` from
`~/.tempoflare-admin-token` the first time (made there with mode 600,
never printed), and checks `/status` and `eth_blockNumber`. With
wrangler logged in on the build box, `sh scripts/deploy.sh [core.wasm]`
does both. `host/wrangler.toml` stays the dev config (R2 bound, admin on).
