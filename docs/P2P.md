# Blocks from Tempo's p2p network

How tempoflare takes finalized blocks and their certificates from Tempo's
peers instead of polling rpc.tempo.xyz, what Cloudflare allows for it, and
what was measured. Every number names the command or route that produced
it; (est.) marks arithmetic. All times are on the Peer DO's clock unless
said otherwise; "timestamp" is the block header's (seconds plus its
millisecond part).

## What runs

~~~mermaid
flowchart LR
    peers["Tempo nodes<br/>(peers.tempo.xyz)"] -->|"RLPx: eth/68 headers, bodies<br/>tempo/1 NewFinalization"| peer
    subgraph pw["worker &lt;name&gt;-peer"]
      peer["Peer DO<br/>p2p_fetch.wasm (64 MiB)<br/>syscalls on cloudflare:sockets, JSPI"]
    end
    subgraph cw["worker &lt;name&gt;"]
      chain["Chain DO<br/>core.wasm: ingest + follower + store"]
    end
    peer -->|"#p2p event: B, Z, R lines<br/>(DO RPC p2pIn)"| chain
    up["rpc.tempo.xyz"] -->|"poll (fallback, catch-up, identity walk)"| chain
~~~

- **The client is tempolang's.** net/p2p_fetch.tl (the x86 follower's
  devp2p source, scripts/node-follow/p2p.sh) is built unchanged for wasm
  by scripts/cf-p2p-core.sh with tlc build0 wasm, whose syscalls are
  imports. host/worker.js's Peer DO answers them on cloudflare:sockets:
  socket, connect, sendto, poll, read, close, clock_gettime, getrandom,
  nanosleep and exit. The blocking ones return promises, which JSPI
  (WebAssembly.Suspending around the import, WebAssembly.promising around
  _start) waits on, so the blocking client needs no rewrite. RLPx (EIP-8
  auth and ack, secp256k1 ECDH, AES-CTR frames, keccak MACs), snappy,
  Hello, Status with the EIP-2124 fork id, and the tempo/1 certificate all
  run in tl0.
- **What it takes from peers.** tempo/1's NewFinalization (a node's newest
  certificate when a session comes up, then each new one) names a block by
  hash; p2p_fetch asks its header by hash, then the headers from its next
  block by number and their bodies, and prints node/fetch.sh lines: B, Z
  when it holds the block's own certificate, R. The Peer DO hands each
  block with its own certificate to the Chain DO.
- **What the Chain DO does with it.** The ingest (src-tl/cf/ingest.tl
  ig_p2p) feeds a "#p2p" block to the follower only when it is the next
  block, has its own certificate and its epoch's identity is proven (the
  anchor walk, ig_id_need). The follower checks it exactly as a polled one:
  header hash, parent link, body, transactions root, senders, the
  certificate against the epoch's identity, execution, state root,
  receipts root, bloom, gas. Anything else is skipped and the poll brings
  it. A fed block drops the poll in flight (ig_gen), and while peers
  deliver (one fed in the last 5 s) the poll at the tip waits p2p_poll_ms=
  (default 2000) instead of poll_ms=. tf_status counts p2p.
- **The RPC stays.** Catch-up, the identity walk and any gap go through
  the poll: tempo/1 has no request message, so a peer gossips only new
  certificates, and the ingest takes no block without its own.
- **Two fixes to p2p_fetch**, carried as scripts/cf-p2p-fetch.patch (applied
  at build time; skipped once tempolang has them, tempolang branch
  p2p-tip-race): the tip's header is checked against the tip that was asked,
  not against pf_tip, which a certificate arriving while the request waited
  had moved (the peer was dropped, why=201); and an idle pump returns at a
  new certificate instead of running to its 500 ms deadline.
- **Peers.** tempo's chainspec bootnodes are stale (below); the tempo
  binary takes its peers from https://peers.tempo.xyz (its log: "fetched
  bootnodes from endpoint ... count=175"), and so does the Peer DO
  (TF_P2P_PEERS_URL, or TF_P2P_PEERS). It dials the ones that came up
  before first and scores each session by the median of (block whole -
  timestamp). TF_P2P_PROBE=1 first probes them with a TCP connect (6 at a
  time, 2.5 s each, at most hourly) and dials the open ones first;
  TF_P2P_EXPLORE=1 tries every open peer and settles on the fastest. Both
  are off by default (below). When every peer refused twice in a row it
  stops dialing for 1 min, doubling to 1 h.
- **Deploy.** deploy.sh TF_P2P=1 writes a second config: the Peer DO in its
  own worker (<name>-peer, so its 64 MiB module never shares an isolate
  with the Chain DO's 120 MiB), bound to the Chain DO across scripts.
  Admin: GET /_tf/p2p (counters, sockets, probe, scores, logs; times=1 the
  per-block timings, forget=1, restart=1, abort=1).

## What Cloudflare allows

| What | Result | Evidence |
|---|---|---|
| Outbound TCP to any port | yes: RLPx sessions to Tempo nodes on 30002..33304 | Peer DO /_tf/p2p: one session from 20:32:42 for its whole run, 0 drops in 150 s, 302 of 303 blocks with their certificates |
| Inbound TCP (listen, accept) | no: cloudflare:sockets exports only connect | probe worker: Object.keys(cloudflare:sockets) = connect, internalNewHttpClient |
| UDP (discv4, discv5) | no: connect is TCP; there is no UDP socket | same; so no discovery, peers come from peers.tempo.xyz |
| Port 25 | refused: "Connections to port 25 are prohibited" | probe worker, edge |
| Cloudflare's own addresses | refused: "proxy request failed, cannot connect to the specified address" | probe worker: 104.16.132.229:80 and 1.1.1.1:53, edge and DO |
| Sockets open at once | 12 of 12 opened in 285 ms (edge) and 309 ms (DO), all held together | probe worker /do and / with 12 peers |
| JSPI | yes: WebAssembly.Suspending and WebAssembly.promising are functions (compatibility_date 2025-11-01) | probe worker /jspi |
| A socket across requests | yes in a DO: the run started by one alarm keeps its socket through every later alarm and RPC | Peer DO: runs=1 while alarms fired every 10 s |
| Hibernation | not with an outbound socket (hibernation is the WebSocket server API's); the Peer DO is kept awake by its 10 s alarm | Cloudflare's Durable Objects docs; not measured |
| Memory | the Peer DO's module: 17 MiB of static data and heap, 28.3 MiB of arena at start, 13.4 MiB more at the first dial | node tests/wasm/run.mjs with TL_WASM_TRACE=2 over builds of 128/120, 192/150 and 64/44 MiB |
| Egress | the Peer DO's sockets leave from Cloudflare's shared addresses (fetch from the same colo saw 2a06:98c0:3600::103) | probe3 /: api.ipify.org |

Which Tempo nodes accept a Cloudflare session:

| From | chainspec presto bootnodes (9) | peers.tempo.xyz (175) |
|---|---|---|
| a residential IP (the Mac) | TCP open 3; RLPx 0 (geth devp2p rlpx ping: EOF on all 3) | devp2p rlpx ping, 32 at once: Hello from 20 (tempo v1.18.2 to v1.19.2, caps eth/66..71 and tempo/1), EOF 57, no answer 71, the rest reset or bad disconnect |
| Cloudflare (DO) | TCP open 3 (the same 3) | TCP open 36 (first probe, 58.2 s) and 55 (second, 50.8 s); RLPx sessions with 1 (185.26.9.175:30326); the other 54 close after the auth packet (p2p_fetch why=102), 19 of them among the 20 that said Hello to the Mac |

An idle connection from Cloudflare to the same 8 peers stays open 4 s (probe3,
connect and read nothing), so they accept the TCP connection and close only
once the auth packet comes: not a firewall. Why they refuse it is not known.
After the Peer DO's peer exploration had dropped about 50 sessions in 25
minutes, the one peer that had accepted it refused it too (182 dials, 182
refused in 113 s), and from the Mac it now ends sessions at Hello
(why=104), while 6 of 8 peers close the Mac's idle connections at once.
The Mac's own p2p_fetch sessions did the same to it: of the 20 peers that
had said Hello to it, the 9 its runs had dialed most reset its connections
40 minutes later, while the 11 it had not still said Hello (geth devp2p
rlpx ping, 21:05). reth scores and bans addresses whose sessions fail or
drop, and to it a TCP connect closed without an auth is one; so the TCP
probe and peer exploration are off by default (TF_P2P_PROBE=1,
TF_P2P_EXPLORE=1), and the Peer DO backs off when every peer refuses. With
both off, at 21:12 every one of the 25 peers it dialed still refused it
(23 after the auth, 2 at connect; /_tf/p2p logs); after the 60 s backoff
185.26.9.175 took a session again at 21:13 and kept it (785 blocks with
their certificates by 21:21, 0 drops).

## Measured

Per block, the Peer DO notes when its RLPx peer's block was whole with its
own certificate (p2p), when upstream's consensus_getFinalization first
answered for it (rpc: polled 4 heights a time every 100 ms, so to within
one poll, rpcu), and the header's timestamp (GET /_tf/p2p?times=1).

| | median | p90 | p99 | blocks | source |
|---|---|---|---|---|---|
| p2p: block whole - timestamp, before the pump fix | 1,288 ms | 1,568 | 1,677 | 179 | times, 20:36 |
| p2p: block whole - timestamp, after it | 1,083 ms | 1,216 | 1,759 | 226 | times, 20:57 (peer 185.26.9.175) |
| rpc: certificate served - timestamp | 706 ms | | | 30 | times, 21:01 (rpcu <= 400 ms) |
| p2p: block whole - timestamp | 1,088 ms | 1,134 | 1,249 | 474 | times, 21:21 (52,094,122..52,094,632, peer 185.26.9.175) |
| rpc: certificate served - timestamp, the same blocks | 666 ms | 755 | 1,093 | 474 | same (rpcu p50 107 ms, p90 121) |
| production, RPC poll: executed - timestamp (lag_ms) | 568 to 851 ms | | | 5 | GET https://tempoflare-full.gakonst.workers.dev/status, 20:43 |

On the same 474 blocks (21:13 to 21:21) the certificate came from the RPC
427 ms before the p2p peer's block was whole (median; p10 487, p90 346;
p2p first in 6 of 474).
The peer is slower than upstream's RPC: its certificate comes when it has
imported the block itself, and p2p_fetch then spends 3 round trips (tip
header by hash, headers by number, bodies: 29 to 68 ms each from the DO,
the probe's TCP connect times) before the block is whole. So with the only
peer that accepted Cloudflare, p2p would add about 400 ms to the e2e time,
not cut it (est.: 1,083 + the Chain DO's step against production's 568 to
851 ms).

Other numbers:

- p2p_fetch's catch-up from a DO (no certificates, so not fed):
  51,982,678 to 51,984,758 in 20 s, 104 blocks a second (/_tf/p2p logs,
  20:49:35 to 20:49:55).
- Sessions with the tip fix: 0 drops in 150 s on Cloudflare and in 20 s
  from the Mac, against a drop every 0.2 to 5 s before it (5 of 7 the
  tip header check, a debug build's "H" lines).
- Chain p2p1, the RPC catch-up after its snapshot of 51,970,605: 10.8
  blocks a second (GET /status at 20:35:25 and 20:51:48: 51,972,923 to
  51,983,572), so it reaches the tip about 3.4 h after the import (est.).
  Until then no block from the peers can be the next one, and the Peer DO
  follows the head to time them.

## What would make p2p faster than the RPC

- A peer that has the certificate first: a validator (its marshal persists
  a finalization as consensus makes it). Validators admit only the epoch's
  players on the consensus network, and their execution p2p ports were not
  among the peers that accept Cloudflare.
- Several sessions at once, the first certificate taken: 12 sockets open
  at once, but each p2p_fetch instance is 64 MiB, so one isolate holds one.
  A smaller p2p_fetch (its 13.4 MiB of devp2p buffers and 17 MiB of
  static data) or several Peer workers.
- One round trip fewer at the tip: when the certificate is for the next
  block, its header (asked by hash) can go straight to the bodies request.
