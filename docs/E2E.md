# e2e new-payload time

The headline number of the stateful node: for each block, the time from
the moment the Chain DO first holds its payload to the moment it was
executed with every check passed ("verified"), and to the moment the
commit that holds its state is durable in the DO ("durable"). How far the
node trails the chain is not part of it (that is lag: /status's
lag_finalized and lag_ms).

Every number below names the command that produced it. "Live" numbers
ran on Cloudflare (the worker tempoflare-e2e, chain e2e1, bootstrapped
from the 51,970,605 snapshot with scripts/snap-upload.sh); "offline" ones
ran the same wasm under node on the shared 5-core box (load 2 to 7).

## The stages

    first answer with the payload  (seen_at)
      |  cert_wait   the block came before its certificate; refetched with it
    answer with block + certificate (recv_at)
      |  queue       answer in to the step's start (0: one step at a time, nothing waits)
    step start
      |  step        one synchronous tf_step: JSON decode and RLP rebuild, the
      |              certificate's BLS check, execution, state root, receipts root,
      |              bloom and gas against the header; plus the commit's writes when
      |              this step commits
    verified       (seen_at -> step end)
      |  batch_wait  until the step that commits it (commit_blocks=, default 64 in
      |              production: 63 of 64 blocks wait for their batch)
      |  commit_step that step
      |  sync        its end to ctx.storage.sync() resolving: the transaction
      |              acknowledged by storage
    durable        (seen_at -> sync)

and before all of it, outside the metric: fetch (the FETCH action to the
answer's last byte, the host's pacer included) and upstream (the POST to
its headers). Per block the host also counts the state reads during its
execution (pg_get per table, misses, bytes), and per commit the rows and
bytes written per table.

## The clock

Workers move Date.now() and performance.now() only across I/O, never
inside synchronous code, and that holds inside a Durable Object. Measured
on tempoflare-e2e with GET /_tf/clock (admin; host/worker.js clockProbe):

- 300,000 SQLite statements in one synchronous loop: both clocks read the
  same value before and after it (sync_date_ms 0, sync_perf_ms 0), on
  every run.
- after a timer (setTimeout 0, twice) the clock had moved by 0 ms in 8 of
  10 runs whose loops took 0.2 to 2 s of wall time (curl), and by the
  loop's time in the other 2: a timer is not a clock.
- ctx.storage.sync() with nothing to write, storage.get, getAlarm,
  crypto.subtle.digest and a service-binding call to the worker itself
  resolve without moving it.
- a GET of a Cloudflare edge page (cdn-cgi/trace, 2 to 4 ms) does move it:
  `/_tf/clock?pre=1&mode=sql&n=N&p=cf,cf` (a probe, the loop, a probe)
  read 2 ms around nothing, 81 to 101 ms around 50,000 statements, 830 to
  1,214 ms around 100,000 and 3,651 to 3,948 around 200,000, the last
  within 0.3 s of curl's wall time. For the shorter loops curl's request
  took 0.4 to 0.9 s more than the probes' span (unexplained: the stamp
  cannot see work after the handler returns, such as freeing 50,000
  cursors), so a stamp is a lower bound on the wall time an isolate spent,
  and an upper bound on the step it follows by one probe round trip.

So the core's own clock (tf_now, which the follower's us= and the old
/status import_us read) never moves inside a step: import_us was 0 for
that reason, not because nothing measured it. The host now stamps a
step's end with the first real I/O after it: a GET of TF_PROBE_URL started
as the step returns (at most 2 in flight, counted against the alarm's
fetch budget), or the storage sync when the step committed, whichever
resolves first. "step" and "verified" therefore include up to one probe
round trip (2 to 3 ms) and are upper bounds; "durable" is exact (it is the
sync itself). /status import_us is now that measured step, in us.

Inside a step the stages cannot be timed on Cloudflare, so their split
comes from the same wasm under node, where the clock moves (below).

## Inside the step (offline, node)

The deployed core (tempoflare-full's core.wasm, sha256 c7d0eec4...)
following live mainnet under node with a CPU profile, from the
51,981,780 database, 32 blocks a step while catching up:

    node --cpu-prof --cpu-prof-interval 200 tests/cf/full_host.mjs core.wasm \
      --db <copy of the 51,981,780 database> --keep --live 240 \
      --cfg 'rpc=https://rpc.tempo.xyz\npoll_ms=250\ncommit_blocks=64\nrole=chain\n'

240 s, 156 fetches (about 4,990 blocks, 51,981,781 to 51,986,582, every
one ok with its certificate), 153.5 s of CPU in tf_step: 30.7 ms a block.
Inclusive profile time by stage (203.4 s of samples, profiler overhead
included):

| stage | functions | share |
|---|---|---|
| certificate | fin_check (nfin_verify: two G1 decompressions and subgroup checks, hash to G1, one two-pairing product with its final exponentiation) | 76.0% |
| execute | imp_execute (transactions 2.4%, block begin 1.5%, state root 1.2%, state reads resolved 1.0%, senders 0.2%) | 6.7% |
| state reads | pg_get (node:sqlite, under execute and root) | 2.5% |
| decode | the answer's JSON (cj_*) and the block's RLP rebuild with its hashes (ig_build) | about 2.1% |
| commit | ig_commit (the write-back flush, pg_put, the RPC's blocks) | 1.0% |
| the rest | the node host, fetch, JSON of the answers | about 11% |

Within the certificate, 38.5% of all CPU was in three tl0c runtime helpers
the wasm backend calls instead of inlining (function indices 9, 11 and
12: mulhi, adc, sbb), from BLS12-381's field multiplication and Montgomery
reduction.

**tl0c inlining them** (tempolang branch e2e-wasm-inline-carry: the same
bodies, carry global and traps, emitted at each call over nine more locals
per function; seed rebuilt to its fixed point; tests/wasm/crypto.sh 32 of
32): the same 400 mainnet blocks 51,981,781..51,982,180 over two copies of
the 51,981,780 database,

    node tests/cf/full_host.mjs <core> --db <copy> --keep \
      --lines b51981781_400.txt --defer 64

| core | CPU a block, mean | median step | p99 step | rows written / read a block |
|---|---|---|---|---|
| as deployed (seed tl0c) | 31.5 ms | 25.47 ms | 79.98 ms | 16.2 / 12.5 |
| tl0c with the helpers inline | 12.87 ms | 9.55 ms | 50.35 ms | 16.2 / 12.5 |

2.45 times less CPU a block, all 400 ok with their certificates (fin ok
400), the same rows. The core grows from 1,918,908 to 2,466,969 bytes;
memory is unchanged (1,920 pages).

## Live (Cloudflare)

tempoflare-e2e, chain e2e1: the 51,970,605 snapshot imported over
/_tf/snap (scripts/snap-upload.sh, 208 steps, state root ok), then
following mainnet with every check on. The chain was 116,000 blocks
behind; catching up at 32 blocks a fetch measured 10.6 blocks/s, bound by
rpc.tempo.xyz (2 to 6 s a 65-call fetch, 429s answered by the pacer, 36
calls/s after its back-off; other test chains and production share the
upstream). The e2e numbers below are therefore taken with ahead=1:
every fetch asks one block, every step executes one, as at the tip, so a
step is what a tip block costs; and the upstream load stays small. What
this does not show is cert_wait, which needs the tip (old blocks always
have their certificate): production's /status shows it.

Each row: \`node scripts/e2e.mjs https://tempoflare-e2e.gakonst.workers.dev
<minutes> 15\` (every block's record from GET /_tf/blocks), the worker's
TF_CONFIG \`poll_ms=250\ncommit_blocks=<W>\nahead=1\`, all blocks ok.
Milliseconds, p50 / p90 / p99 / max:

| core, W | blocks | step = verified | commit step | durable | rows written a block |
|---|---|---|---|---|---|
| as deployed (seed tl0c), 64 | 2,040 (51,987,656..51,989,695) | 4 / 9 / 121 / 411 | 143 / 209 / 411 / 411 | 6,173 / 11,668 / 14,635 / 15,728 | 18.78 |
| tl0c inline, 64 | 3,430 (51,975,667..51,979,096) | 3 / 7 / 96 / 271 | 106 / 161 / 271 / 271 | 4,244 / 8,212 / 13,787 / 21,292 | 18.91 |
| tl0c inline, 8 | 1,827 (51,985,232..51,987,058) | 3 / 53 / 86 / 194 | 61 / 84 / 118 / 194 | 501 / 1,632 / 3,081 / 6,332 | 30.78 |
| tl0c inline, 1 | 2,069 (51,982,673..51,984,741) | 37 / 54 / 92 / 165 | (every step) | 37 / 54 / 92 / 165 | 51.81 |

What the rows say:

- **The core as deployed** verifies a tip block in 4 ms at the median
  (mean 7.2, p99 121 ms: the commit steps), and makes it durable 6.2 s
  later at the median at this rate (the batch wait). On Cloudflare the
  tl0c inlining is worth much less than under node: mean step 7.2 to
  5.4 ms, commit step p50 143 to 106 ms, p99 121 to 96 ms (workerd's V8
  presumably inlines the helpers itself; node 24's did not), against 2.45
  times less CPU under node.

- **verified** is 3 ms at the median for a one-block step that does not
  commit (decode, the certificate, execution, roots), probe round trip
  included; its tail (p99 86 to 109 ms) is the steps that commit.
- **durable is the batch.** At W=64 a block waits for 63 more: 4.2 s at
  the median here, at about 7 blocks a second; at the tip's 1.85 blocks a
  second the same wait is about 17 s at the median and 34 s at most
  (arithmetic: 32 and 63 blocks of 0.54 s). At W=1 every block is durable
  37 ms (p50) to 92 ms (p99) after its payload arrived, 115 times sooner at
  the median than W=64's 4.2 s, for 2.7 times the rows.
- **A commit has a fixed cost.** The commit step takes 37 ms committing
  one block (52 rows), 61 ms committing 8 (246 rows) and 106 ms committing
  64 (about 1,200 rows): about 34 ms a commit plus 0.06 ms a row.
  Batching pg_put into 33-row INSERT statements (fewer SQLite calls, the
  same rows) did not move it (commit step p50 119 ms against 106 over
  2,608 blocks), so it was not kept.
- **Rows written** are what the cadence costs: 18.9 rows a block at W=64,
  30.8 at 8, 51.8 at 1 (these blocks: 0.5 transactions a block). At
  160,000 blocks a day that is 3.0, 4.9 and 8.3 M rows a day (est.), 91,
  148 and 249 M a month: past the included 50 M, about $41, $98 and $199 a
  month at $1 a million (est., the included rows shared with everything
  else on the account).
- **sync** reads 0: the storage sync resolves within the probe's round
  trip of the commit step's end, so the commit step's stamp is the sync's
  and "commit step" already holds the durability wait.

Upstream, outside the metric: a one-block fetch (3 calls) 107 to 148 ms
at the median, p99 1.2 s.
