# A Tempo validator in a Durable Object

tempoflare's Validator DO runs tempolang's voting Simplex validator
(drivers/sx_validator.tl: consensus/simplex.tl's voter, BLS12-381 threshold
votes signed with its share, certificates assembled and checked, epochs and
the DKG reshare) on Cloudflare. In a localnet with four native tempolang
validators it is the fifth vote of every quorum, so the chain finalizes only
while it votes. This page is what runs, how to run it, what was measured and
what Cloudflare limits.

    sh scripts/cf-val-core.sh                       # target/cf/val.wasm (96 MiB)
    sh tests/cf/val_smoke.sh target/cf/val.wasm     # boots as slot 6 (gate cf_val)
    sh tests/cf/valnet/gate.sh target/cf/val.wasm   # localnet, DO core under node (VALNET=1)
    bash tests/cf/valnet/cf.sh URL 180              # localnet, slot 6 on a deployed worker
    node tests/cf/valnet/latency.mjs OUT            # what a run measured

## What runs

~~~mermaid
flowchart LR
    subgraph hand["one host: tempolang's tests/node/tlnet localnet (chain 1337, 7 slots)"]
        n2["slot 2<br/>native full-state<br/>validator"] & n3["slot 3"] & n4["slot 4"] & n5["slot 5"]
        br["tests/cf/valnet/bridge.mjs<br/>127.0.0.1:8600<br/>(slot 6's address)"]
    end
    n2 & n3 & n4 & n5 -->|"TCP dial: SAKE + CUPS<br/>(commonware p2p)"| br
    br -->|"one WebSocket per TCP connection<br/>/_tf/val/conn (bytes only)"| v
    subgraph cf["Cloudflare: worker tempoflare-consv"]
        v["Validator DO<br/>host/worker.js class Validator"] --> core["core.wasm (tl0)<br/>peers_cf.tl: handshake, records<br/>sx_validator.tl: votes, certs, DKG<br/>simplex.tl, BLS12-381"]
    end
~~~

- **The core** (scripts/cf-val-core.sh) is src-tl/tests/sx_validator.files,
  tempolang's own build list of the validator, with src-tl/cf/peers_cf.tl in
  place of net/peers.tl, then src-tl/cf/val_step.tl and val_wasm.tl. Nothing
  of the validator is rewritten: peers_cf.tl gives net/peers.tl's API
  (npv_init, np_poll, np_send, np_bcast) over the host's connections instead
  of sockets, poll(2) and an 856 MB shared map; it authenticates each
  connection as net/peers.tl's listener does (a committee key, then
  commonware's SAKE handshake, then CUPS ChaCha20-Poly1305 records, all
  net/stream.tl). val_step.tl is sx_validator's main loop as a step
  machine: an event, then loop turns until no whole message is left, then
  the next turn's ALARM (50 ms). The node hooks are consensus/hooks_stub.tl's:
  a proposal is verified by its hash, its parent and its
  TempoConsensusContext (epoch, view, parent view, leader), not executed,
  and the validator proposes nothing (its own views time out and are
  nullified).
- **The ABI** gains three events and two actions (src-tl/cf/abi.tl,
  host/worker.js): 5 CONN_OPEN, 6 CONN_DATA, 7 CONN_CLOSE ([u32 conn]
  [bytes]) and 6 CONN_SEND, 7 CONN_CLOSE. The host opens a connection in
  the core at its first bytes.
- **The host** (host/worker.js, class Validator, bound only with
  TF_VALIDATOR=1 in scripts/deploy.sh) accepts WebSockets at
  /_tf/val/conn (admin token), runs every step through Core.step as the
  Chain DO does, sends CONN_SEND bytes on the WebSocket, and runs the
  core's ALARM as a setTimeout, with a storage alarm 5 s on as the
  watchdog. /_tf/val/status gives the core's counters and the host's step
  and timer samples, /_tf/val/votes the last 4,096 vote and finalization
  lines, /_tf/val/reset boots a fresh core (a new localnet run). The keys
  come from the secret TF_VAL_CONFIG (sk=, share=, extra=, epoch_len=,
  gen=, tmo=), never from vars.
- **The tunnel** (tests/cf/valnet/bridge.mjs) carries bytes only: the keys,
  the handshake and the records are the core's.
- **The localnet** (tests/cf/valnet/run.sh) is tempolang's tests/node/tlnet
  genesis and test keys (7 slots, epoch length 40): slots 2..5 run the native
  full-state validator (scripts/node-devnet/build-validator.sh), slot 6 is
  the DO. Slots 0 and 1 are absent, so 5 of 7 votes, a quorum exactly, need
  slot 6. Slot 6 holds the committee's highest key, so every other member
  dials it (net/peers.tl dials only the keys after its own) and it never has
  to dial out.

## Measured

Every run is tests/cf/valnet/run.sh's localnet on the shared 5-core x86
host (other lanes building), 4 native validators, slot 6 as named;
numbers from tests/cf/valnet/latency.mjs and the DO's /_tf/val/status.

| slot 6 | command | finalized | blocks/min | slot 6's finalize vote in | epochs | propose to finalized at the natives p50 / p90 / p99 / max |
|---|---|---|---|---|---|---|
| core under node | run.sh 90 with SLOT6=wasm | 46 heights in 90 s | 35.7 | 46 of 46 | 0, 1 (share 6 after the DKG) | 317 / 503 / 606 / 607 ms |
| core in local workerd (wrangler dev) | cf.sh http://127.0.0.1:8797 120 | 66 | 35.3 | 66 of 66 | 0, 1 | 294 / 449 / 487 / 498 ms |
| Validator DO on Cloudflare (SEA) | cf.sh https://tempoflare-consv.gakonst.workers.dev 180 | 102 | 36.0 | 102 of 102 | 0, 1, 2 | 423 / 606 / 747 / 945 ms |
| the same, warm tunnel pool | cf.sh ... 180 | 102 | 36.6 | 102 of 102 | 0, 1, 2 | 425 / 484 / 521 / 555 ms |
| the same, this commit's build (core sha256 027525e19eace136) | cf.sh ... 180 | 103 | 35.7 | 103 of 103 | 0, 1, 2 | 399 / 498 / 646 / 816 ms |

In the last Cloudflare run the DO sent 102 notarize, 65 nullify and 102
finalize votes, checked 1,060 incoming votes with BLS against their
senders' share keys (0 bad) and 12 certificates (0 bad), verified 102
proposals (0 refused), took part in two DKG reshares (entered epochs 1 and 2
with its new share), ran 13,175 core steps and 15,450 loop turns (at most 5
in one step), moved 417,394 bytes in and 326,233 out in 2,313 records, with
0 rollbacks. 46 of 46 (node), 66 of 66 and 102 of 102 heights were
finalized with slot 6's finalize vote in the certificate (an F line with
" *"), and the natives agreed on every digest.

- **Latency.** From a leader's proposal to its finalization at the
  natives, the DO on Cloudflare adds about 130 ms at p50 over the same core
  in workerd on the host (425 against 294 ms): a request from the host to
  the DO takes 68.6 ms at p50 (50.0 min, 92.2 p90; node fetch to
  /_tf/val/start, 29 requests, edge SEA), and slot 6's notarize and
  finalize votes each cross it once.
- **CPU per step** (the core under node: tests/cf/val_host.mjs times each
  tf_step): CONN_DATA (a peer's bytes: record opening, BLS checks of votes,
  certificate assembly) median 22.0 ms, p99 232.1 ms, max 327.3 ms over 591
  steps; TICK median 0.036 ms, p99 4.3 ms over 1,244 (run.sh 90 with
  SLOT6=wasm). The gate (tests/cf/valnet/gate.sh, 75 s, 44 heights):
  CONN_DATA median 19.3 ms, p99 141.9 ms, max 153.6 ms over 613 steps.
  Inside Workers the same timing reads 0 (below).
- **Memory.** 96 MiB declared (min = max) of the isolate's 128 MB: the heap
  holds 25 MB free after boot (tests/cf/val_host.mjs logs the heap's
  notes), and the arena (60 MiB) holds 48 MiB in allocations of 1 MiB or
  more (the resolver's buffers, the peers' receive buffers). tempolang's resolver
  keeps 64 blocks of 8 MiB (512 MiB) to answer peers;
  patches/tempolang/0001 makes that 2 in a wasm-tf build.
- **Liveness after a restart.** /_tf/val/reset 75 s into a run (a fresh core,
  as an isolate eviction gives one, since nothing is journaled yet): the
  natives had finalized 43 heights before it and 1 after it in the
  remaining 105 s. The fresh validator starts in epoch 0 at view 1 while
  the chain is in epoch 1; with no journal, no epoch state and no catch-up
  in the consensus-only core it never votes again, and the network, which
  needs its vote, stalls.

## What Cloudflare limits

- **Inbound connections.** A Durable Object accepts HTTP and WebSockets,
  not TCP. Validators dial each other's TCP addresses, so a validator in a
  DO needs a tunnel at its registered address (tests/cf/valnet/bridge.mjs
  here) or peers that speak WebSocket. Measured: a WebSocket from the host
  to the DO opens in 917 ms at p50 (956 max) in the warm-pool run (929 and
  1,142 in the next), longer than a dialing
  tempolang validator waits for the handshake's answer (net/peers.tl
  NP_CONN_MS, 1 s): in the run before the warm pool 2 of 11 connections
  failed and the natives redialed. The tunnel keeps 2 WebSockets open ahead
  and the host opens a connection in the core only at its first bytes.
- **Outbound connections.** Workers can dial TCP (cloudflare:sockets
  connect), which would let the DO dial the members whose key sorts after
  its own, as net/peers.tl does; not wired (host/worker.js imports only
  cloudflare:workers, and np_dial gives 0). Until then the DO must hold the
  committee's highest key, or every peer must dial it.
- **Clock.** Date.now() does not advance while JavaScript or wasm runs, only
  across I/O. Every step time the host took on Cloudflare reads 0 ms
  (status step_ms: 13,175 steps, p99 0, max 0), and the core's own clock
  reads the time its event arrived; consensus timeouts only need that. The
  timer samples (Date.now() in the setTimeout callback minus its due time)
  read -26 ms at p50, 0 max, so they say nothing about real lateness. CPU
  has to be measured elsewhere (the node numbers above).
- **Timers.** A DO has one storage alarm; the validator's 50 ms loop runs
  on setTimeout while the object is awake (no storage write, no billed
  request) and the alarm only wakes it.
- **CPU.** No step came near a limit: the largest CONN_DATA step under node
  took 327 ms, the per-invocation CPU limit is 30 s by default.
- **Eviction.** A DO isolate can be dropped at any time (a deploy, a move,
  idleness, a runtime update), and its memory with it. tempolang's
  validator journals every vote before it is sent so a restart never votes
  twice in one view, and keeps its epoch, DKG and share state on disk;
  without them a restarted DO validator either double-votes (slashable on a
  real network) or, as measured, stops. Those files are not yet in DO SQLite
  (val_wasm.tl's open gives ENOENT). The step ABI already gives the
  guarantee the journal needs: a step's actions, the votes it sends, run
  only after its transaction (its pg_put rows) committed.
- **Key custody.** The ed25519 network key and the BLS share are a Workers
  secret (encrypted at rest, readable by the code and by anyone who can
  deploy to the account), copied into wasm memory. There is no hardware key
  store, remote signer or attestation of the code that holds them.
- **Proposing.** The core verifies proposals by hash, parent and consensus
  context only; proposing and verifying by execution need the state and the
  block builder (node/val_glue.tl, node/propose.tl) in the DO, as the
  Chain DO already executes mainnet blocks against its SQLite state.
- **Mainnet.** Tempo's validator network admits only its registered keys,
  so a DO can follow mainnet's consensus messages only as certificates:
  rpc.tempo.xyz's consensus_subscribe (WebSocket) pushes every finalization
  with its block and certificate (54 in 30 s, no view gaps, 13,982 bytes at
  most, node 24's WebSocket client, 2026-12-03), and no notarizations or
  nullifications.
