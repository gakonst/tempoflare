# Recorded mainnet fixtures (the x86 reference)

What tempolang's x86 stateless witness follower (`drivers/node_follow.tl`,
`WITNESS=1`, built for x86-64 from the pinned submodule) saw and printed on a
window of finalized mainnet blocks, fetched from https://rpc.tempo.xyz
through a recording proxy. `tests/cf/replay.mjs` holds the wasm core to it.

| Path | What |
|---|---|
| `mainnet-51774052-5/` | 5 consecutive finalized blocks 51774052..51774056: 12 txs, 4 storage-branch collapses in the NONCE precompile, the epoch 2396 identity from boundary block 51753599 |
| `  calls.jsonl.gz` | every JSON-RPC call the reference's fetcher made, one per line: `{method, params, response}` (79 calls) |
| `  vectors.txt.gz` | the vector lines the fetcher fed the follower (K, B/T/F/A/S/W/H/X/Y/Z, Z certificate, R) |
| `  follow.out` | the follower's output: TXG and blk lines, and the summary (all_ok=5, fin_ok=5) |
| `  first` | the first block |
| `follow_<start>_<n>.bin.gz` | a recorded live run of the core itself (`follow_host.mjs --record`), for `follow_replay.sh` |
| `ingest_ids_2042_2406.bin.gz` | the boundary blocks of epochs 2042..2405 (`eth_getBlockByNumber(b, false)`) and their certificates (`consensus_getFinalization`, without its `block`), `node tests/cf/fetch_ids.mjs 2042 2406 OUT`, for `ingest_id.sh` and `ingest_replay.sh` |
| `ingest_ids_2406_2411.bin.gz` | the same for epochs 2406..2410 (`fetch_ids.mjs 2406 2411 OUT`), so `p2p_feed.mjs` proves epoch 2411's identity |
| `p2p_52089302_59.txt.gz` | tempolang's p2p_fetch (scripts/cf-p2p-core.sh, under node with JSPI) on mainnet's p2p network from 52,089,302: 59 blocks, 53 of them with their own tempo/1 certificate (B, Z, R lines), after a K line (epoch 2411's boundary block's extra data, unused); for `p2p_feed.mjs` |

A blk line's `us=` and `lag_ms=` are wall times: lines are compared up to
`us=`. The block hash in it covers the header, so its state root, receipts
root, bloom and gas used; the verdict words say the follower recomputed and
matched each of them.

## The gate

    sh tests/cf/x86_replay.sh target/cf/follow.wasm

runs, per fixture, the x86 vectors through the wasm follower (`--lines`),
then the whole core as the Chain DO runs it (`--dst`), its FETCHes answered
from `calls.jsonl`, under every host adversity of README.md's ABI: FETCHED
twice, out of order or held back, a FETCH lost, upstream 429, 502 or status
0, a body over TF_IN_CAP (window and batch halving), a rollback of each
commit, a reboot and an eviction before every step; and random seeds of all
of them at once. Repro one run with flags, such as

    node tests/cf/replay.mjs target/cf/follow.wasm tests/cf/fixtures/mainnet-51774052-5 --narrow 3 --reboot-at 8

(`REPLAY_TRACE=80` prints every upstream call).

## Recording another window

From a clone with the x86 reference built (its tools: a recording JSON-RPC
proxy, a splitter into per-call lines and the reference fetcher), within
about 4500 blocks of the head (the RPC's proof window): run the fetcher
through the proxy into the x86 follower, split the proxy's log into
`calls.jsonl`, keep its stdout as `vectors.txt` and the follower's as
`follow.out`, gzip the two large files, and check the directory with
`node tests/cf/replay.mjs CORE.wasm DIR --lines` before the full run.

## JSON-RPC answers (rpc_*)

`rpc_<name>.reqs.jsonl` is a request set (`node tests/cf/rpc_compare.mjs gen
--block N`, one `{method, params}` a line, every block parameter N) and
`rpc_<name>.ref.json.gz` https://rpc.tempo.xyz's answers to it (`cmp ... --record`:
the block, then each answer's result or error code).

- `rpc_genesis_39`: block 39, over tempolang's presto_genesis vector (92
  requests; tests/cf/rpc_replay.sh, wasm).
- `rpc_mainnet_4260`: block 4,260, over the 3840 snapshot and blocks 3841..4260
  (59 requests; tests/cf/rpc_replay.sh, x86).
- `rpc_mainnet_49882160`: block 49,882,160, over the TLSNAP02 of block
  49,882,120 (781 MB, not in the tree) and blocks 49,882,121..160 (286
  requests, 112 of them eth_call); not a gate, the record of the README's
  measurement.
