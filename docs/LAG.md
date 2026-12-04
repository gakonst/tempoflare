# Lag at the tip: why it spiked and what removes it

The deployed follower (tempoflare-full, chain full1) sat at lag median 0
but showed rare spikes, measured from outside with `node scripts/watch.mjs
URL 115 30` (a poll every 30 s, lag = upstream's finalized head minus the
follower's height, both read in the same request):

| run | spike | blocks in that 30 s | err counter |
|---|---|---|---|
| watch-full3, 09:40:15 UTC Dec 3 | lag 46 | 10 (normally about 56) | 19 to 19 |
| watch-full4, 12:16:30 UTC Dec 3 | lag 18 | 37 | 24 to 25 |

The follower is one fetch in flight (src-tl/cf/ingest.tl): at the tip it
polls `eth_blockNumber`, the next block and its certificate every
`poll_ms` (250), and a block is fed only once its certificate is there.
Upstream answered those polls in 90 ms at the median, 157 ms at p90 and
208 ms at most (the last 96 fetches of full1, `/_tf/logs`), so the normal
lag is 0 or 1 block. Two paths stall it for seconds:

1. **An answer that never comes.** The core sends a fetch again only after
   `IG_RETRY_NS`, 20 s; the host waits 30 s (TF_FETCH_TIMEOUT_MS) and the
   late answer carries an old generation, which the core drops without
   counting an error. A 20 s stall with no error is the 46-block spike:
   10 blocks in 30 s and the err counter unchanged.
2. **A refusal.** rpc.tempo.xyz answers a burst with 429 and the body
   `rate limited, try again in 26ms` but the header `retry-after: 1`
   (curl, measured). The host retried after the header's 1 s, up to 4
   times, cutting its pacer by 30% each time; then the core counted an
   error and backed off 1 s, 2 s, 4 s ... up to 32 s. full1 at that point:
   fetch_status 200: 22,386, 429: 7 (after the host's retries),
   retries_429 156, err 39. One counted error with seconds of retries
   before it is the 18-block spike (err 24 to 25).

Neither is compute or storage: at the tip full1 used 82.5 s of DO CPU in
20 minutes (Cloudflare's durableObjectsPeriodicGroups, 21:20 to 21:40 UTC
Dec 3), about 37 ms a block with the polls included, so the object is
idle over 90% of the time (est.), and replays after an eviction were not
involved (the height never moved back in either run).

## What changed

| where | what | default | the low-lag deploy |
|---|---|---|---|
| ingest.tl | `retry_ms=`: a poll unanswered this long is sent again (a catch-up window still waits 20 s: its parts wait for the pacer) | 20000 | 2500 |
| ingest.tl | `bo_ms=`, `bo_max_ms=`: the backoff after a refusal | 1000, 32000 | 100, 2000 |
| ingest.tl | `poll_ms=` (existing) | 250 | 100 |
| worker.js | TF_HEDGE_MS: a whole poll (at most TF_HEDGE_CALLS = 3 calls) unanswered or refused is sent once more, first 200 wins, the other aborted; the clock starts after the pacer | off | 300 |
| worker.js | a 429 that names its wait is retried after it (up to 12 times) and cuts the pacer 10% | | always |
| worker.js | TF_FETCH_TIMEOUT_MS | 30000 | 30000 |
| worker.js | TF_ALARM_BUDGET_MS (fewer alarm boundaries) | 20000 | 60000 (TF_CPU_MS 120000) |
| worker.js | stats.lag: lag_ms (block timestamp to import) p50/p99/max over the last 16,384 blocks, gaps between blocks, every stall over 1.5 s with the fetches around it, gaps between alarms | | always |

## Catching up

A new chain imports the 51,970,605 snapshot (2,419 s through
`snap-upload.sh`, state root ok) and then follows about 120,000 blocks.
Upstream limits calls per caller, and every worker of one Cloudflare
account is one caller: with five chains of this project catching up at
once each got 6 to 12 blocks a second. Three pieces help, all checked by
the core like any answer:

- TF_PREFETCH=1: while behind, the host asks for the next 32-block window
  as soon as it asks for this one and answers the core's next FETCH from
  it when the request is byte for byte the same (nextWindow).
- TF_FETCHERS: Fetcher DOs at other location hints send a window's parts.

What was measured on tempoflare-lag (chain lag1, this branch):

- Import: 2,419 s through snap-upload.sh, state root ok (phase 2).
- Catch-up from 51,970,606, by `/status` height over time: 6.6 blocks a
  second with the account's limit shared (237 429 retries in 2 minutes),
  12.3 with Fetcher objects at local, enam, weur and wnam, 10 to 12 with
  remote fetchers only and prefetch (51 of 52 prefetches used), 0 bad
  blocks throughout. The Chain DO was 60% busy: 720 s of CPU in 20
  minutes (21:20 to 21:40 UTC), about 54 ms a block while catching up.
- The rest of the time went to upstream: windows of 32 blocks took 1 to
  8 s with up to 36 429 retries summed over their 17 parts, while four
  other chains of this account caught up from the same snapshot.

The 2-hour soak at the tip (`node scripts/watch.mjs URL 125 30`) had not
finished when this was written; its numbers belong here.
