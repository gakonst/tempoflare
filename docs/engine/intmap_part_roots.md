# Integration map: state roots and correctness harnesses

Worktree `~/wt/roots5` at `origin/main` = `4f98d3668e0d2b744e0738eec17cfe913216e2e2` (2026-11-26). All path:line refs are from that tree. Read-only; nothing was built or run. Items marked (est.) are guesses.

Naming: the state backend's root function is `state_root(out32)` (`src-tl/store/state.tl:1512`). There is no `bk_state_root`. The node calls it at e.g. `src-tl/drivers/node_follow.tl:630` and `node_build.tl:310`. `bk_state_commit` (`src-tl/node/state_full.tl:912`) and `st_commit_one` (`state.tl:1536`) are commits, not roots.

---
## (A) How state roots are computed

### A0. What is linked per mode (`src-tl/node/sources.sh`)
- `STATE_FILES=full`: `mpt_mem.tl`, `state.tl`, `state_kv_stub.tl`, `node/state_full.tl` (`sources.sh:128-134`).
- `disk` (datadir v1): adds kv, trie_db, eng*, `node/state_disk.tl` (`sources.sh:146`).
- `disk2`: adds pages, v2_index, v2, v2_root, v2_delta, v2_wal, v2_merge, v2_file, v2_wal_file and `node/state_disk2{,_kept,_ev,_rd}.tl` (`sources.sh:148`).
- disk and disk2 still link `state.tl` and `state_full.tl`: the record tables, journal and overlays stay; persistence plus root is a hook. `st_pmode==1` routes the root to `st_persist_root` (`state.tl:1519-1520`).

### A1. In-memory path (full): incremental MPT
`state_root` (`state.tl:1512`) runs:
1. [if the pool is over 3/4 used] `st_compact()` (`state.tl:1523-1525`; parallel variant `:2179`).
2. `st_sync()` (`state.tl:1649`):
   - each dirty slot goes through `st_put_slot` (`:1598`) into `mm_put` on the account's storage trie (record field `ST_A_SNODE`). The key is the 64 nibbles of the cached `ST_S_HSLOT` = keccak(slot); the value is minimal-BE RLP; zero deletes.
   - `mm_flush_begin; mm_flush_add(each changed storage trie); mm_flush_run()` (`:1693-1701`) re-encodes and hashes every dirty storage node, deepest first.
   - each dirty account goes through `st_put_acct` (`:1630`) and `st_acct_enc` (`:1615`). The leaf is RLP[nonce, balance, storageRoot, codeHash, optional TIP-1108 cc ext]. `storageRoot` is the storage trie root's cached ref (`mm_root_at`, `:1618`). The key is `ST_A_HKEY` = keccak(addr), cached in the record, so no hashing at load (`st_load_acct` takes hkey).
3. `mm_root_node = st_atrie; mm_root(st_root)` → `mm_root_at` → `mm_flush_run` → `mm_root_of` (`mpt_mem.tl:737-748`).

- **Where nodes live: RAM only.** `mpt_mem.tl` is a pool of 64-byte-line word blocks, 8 GiB NORESERVE (`mpt_mem.tl:26-60`). Leaf/ext 128 B, branch 256 B. Each node caches its child reference (≤33 B, words 3..7) and a dirty flag; branches carry a dirty-child bitmask (word 29).
- **Incremental:** only dirty paths are re-encoded; clean children are never loaded (`mpt_mem.tl:14-24`).
- **Flush/hash:** `mm_flush_run` (~`mpt_mem.tl:925-1010`) computes heights; all nodes of one height are encoded into a scratch buffer and hashed in one `keccak256_many` (`mm_hash_batch`, `mpt_mem.tl:961`). `mm_fl_queue` (~`:985`) inlines nodes whose RLP is under 32 B. Prefetch stubs (`mm_pf_*`, `mm_pw_add`) and `st_sync_order` (sort by first 12 hash bits, `state.tl:1739`) keep the walk cache-friendly.
- **RLP:** `mm_enc_in` with `rlp_put_*`; `mpt_wrap_s` / `mpt_ref` (`mpt.tl:578/566`): inline if under 32 B else keccak.
- **From-scratch reference inside the tree:** `state_root_full` (`state.tl:2400`) via `sr_*` (`state_root.tl:23-137`) over the batch builder `mpt_root` (`mpt.tl:904`; `mpt_build` `:640`, alloy-trie HashBuilder shape). Tests compare incremental vs this.
- **Ordered tries** (tx, receipts, withdrawals roots): `trie_begin/put/root` in `store/trie_iface.tl:51-118` over `mpt_mark/put/root`, with a 4-slot memo for one-entry tries (`:15-27`).
- Forked variants: TL_PARX workers set `st_hlazy` to skip slot-key hashing (`mpt.tl:20-30`); `state_cow_own` (`state.tl:1507`) makes forked builders copy trie paths.

### A2. Which keccak
- All trie hashing goes through `st_keccak256(src,n,dst)` (`src-tl/store/mpt.tl:40`): if `k_jit_fn != 0` it calls `keccak256_jit` (`mpt.tl:43-47`); else a word-wise absorb over `kst` with `keccak_permute` (`mpt.tl:49-116`). It is 1.7× faster than crypto's `keccak256` on 20-64 B inputs (`mpt.tl:35-37`).
- Batched: `keccak256_many(cnt,srcs,lens,dsts)` (`src-tl/crypto/keccak.tl:267`): 8 messages per pass on AVX-512, else one `keccak256` each.
- Permutation: generic `ct_keccak_f` (`crypto/keccak_f.tl`), or `keccak_use_jit()` (`crypto/keccak_jit.tl:1-16`) = `x86_jit.tl` generated code (AVX-512 lanes-in-registers `xjk_build`, 8-way `xjk8_build`; else plain x86-64). `hash_use_jit()` (`crypto/hash_jit.tl:1-12`) flips keccak and sha256 together; the node path calls `keccak_use_jit()` at `exec/pc_jit.tl:84`. All paths are constant-time and give identical digests (`crypto/keccak_jit.tl:18-20`).

### A3. disk2: no trie nodes stored below bucket depth
Design: `src-tl/store/v2.tl:1-50`, `docs/DISK_NODE.md:246-360`.
- **Layout:** FA pages (accounts sorted by keccak(addr)), FS pages (one owner's slots sorted by keccak(slot)), TT (bucket summaries), IX (page index), META (chain) (`v2.tl:3-25`).
- **Virtual trie:** each trie has a depth D. D=0 (≤ 2·`v2_bk()` leaves) is rebuilt whole. D≥1 keeps summaries of every prefix ≤D nibbles in RAM (80 B each, `V2_SE`, `v2.tl:70`); level D is on TT pages. A summary is EMPTY / LEAF (key+value) / NODE (branch depth lcp, hash, nibble key). **No node below D is stored**: a dirty bucket is rebuilt from its leaves, on pages the write already read. Cached branch hashes exist only in these RAM summaries.

Call chain from `state_root` (st_pmode=1):
1. `st_persist_root` (`state_disk2.tl:419`), then `sd2_stage` (`:355`) stages records via hashed-key puts `v2_put_slot_hh(addr,hk,slot,hs,val)` (`v2.tl:2137`); the caller passes keccak(addr) and keccak(slot). Fast path: `v2_unfin_root` (`v2_wal.tl:1140`) when the lists equal the kept layers.
2. `v2_root_pending(out32)` (`v2.tl:2868`): sort staged, per-account stored fields and storage-root carry-over (`:2878-2928`).
3. If `v2r_on()`: `v2r_roots` (`v2_root.tl:3082`) → `v2r_roots1` (`:3089`):
   - `v2r_ah_final` (`:2808`): fold in root-ahead results.
   - `v2r_begin; v2r_plan_storage` (`:787`): one job per dirty bucket or whole-rebuilt owner. `v2r_round` (`:1728`): send to R workers, collect.
   - `v2r_apply_buckets` (`:2877`), `v2r_fix_all(0)` (`:3031`): fix summaries up the levels, one `keccak256_many` per level.
   - Storage roots into staged accounts (`:3110-3135`). Then the account trie: `v2r_plan_trie(0,1,…)`, `v2r_round`, apply, `v2r_fix_all(1)`, `v2_sroot` → out (`:3137-3150`).
   - Else (reference): serial `v2_owner_root` (`v2.tl:2770`) / `v2_trie_update` (`:2706`).
4. Worker side: `v2r_part_r` (`v2_root.tl:1456`) → `v2r_gather` (`:843`, pages read via pread and checked against checksums, merged with staged and delta leaves) → `v2r_flush` (`:1368`): chunk ≤ `V2R_CH=65,536` leaves; every leaf node encoded into one buffer and hashed in one `keccak256_many` (`v2r_queue/drain`, `:1008-1025`); then branches level by level (`v2r_levels` `:1300`, `v2r_branch_msg` `:1205`, `v2r_ext_enc` `:1279`). Jobs larger than a chunk use `v2_build` (`v2.tl:1268`), the byte-exact reference.
5. Single-node encoders (all end in `st_keccak256`): `v2_leaf_ref` (`v2.tl:1136`), `v2_ext_ref`, `v2_sref`, `v2_sroot` (`:1206`), `v2_branch_hash` (`:1220`).

- **Storage vs account root:** the staged account record holds its storage root at offset 176 (empty = `v2_eroot` = keccak(0x80), `v2.tl:130/272`). The storage round fills it; the account trie is then the second round over leaves RLP[nonce,bal,sroot,codehash,cc].
- **Root workers:** default R=8 (`V2R_DEF`, `v2_root.tl:87`; env `TL_V2_ROOTW` 1..16, `:165/294`). Worker 0 = node process; workers 1..R-1 forked once, persistent, SOCK_SEQPACKET socketpairs (`v2r_start` `:1590`, `v2r_serve` `:1514`). Jobs, leaves, page refs and results are MAP_SHARED. Job j → worker (b·R)>>8 for first key byte b: static partition by key (no CAS in tl0; owners are few). A lost worker's share runs in the parent; a speculative fork roots in-line.
- **Root-ahead** (`v2r_ah_*`; `docs/DISK_NODE.md:359-390`): `sd2_ahead` (`state_disk2.tl:782`) every `SD2_AHEAD=256` listings calls `v2r_ah_note` per live-account slot (`:777`), then `v2r_ah_go` (`:826` → `v2_root.tl:2775`) plans buckets whose notes changed; workers 1..R-1 build them while the block executes. **Bucket groups** (`v2r_gr_*`, `v2_root.tl:2205-2330`) hold each bucket's notes so a pass plans only changed buckets. At root an ahead summary is reused only if the epoch/base (superblock generation, delta-layer count and bytes), trie, bucket and clean status match **and** staged leaves are byte-identical. Off with `TL_V2_AHEAD=0`. A planner-in-own-process variant (`store/v2_ahx.tl`) lost and was not landed (`docs/PERF.md:224`).
- **Delta layers** (`store/v2_delta.tl`): unmerged finalized blocks; each job merges staged leaves over layer leaves (`v2r_overlay` `v2_root.tl:658`) over page leaves. One root per block via kept layers (`docs/DISK_NODE.md:270-276`, `state_disk2_kept.tl`).
- **Hashed-key staging:** keys are keccak'd once in the node record (`ST_A_HKEY`, `ST_S_HSLOT`) and passed down; `v2.tl:2033-2150` has the `_hk/_hh` put variants.

### A4. v1 (disk)
`trie_db.tl` stores trie nodes in a KV; `docs/DISK_NODE.md:41` attributes 31% of main-thread time to its root walk. This is what v2 replaces.

### A5. Root cost: what the docs say
- **No doc gives a from-scratch root cost for a 10 GiB state.** Closest:
  - v2 `open` recomputes the root from the summaries: "≤1 s at 10 GiB, ≤5 s at 100 GiB" (design expectation, not a measurement, `docs/DISK_NODE.md:143-145`).
  - Import (builds all tries bottom-up): v1 864 s, v2 target ≤529 s / aim ≤180 s (est., disk-bound) (`docs/DISK_NODE.md:19-22, 645-660`).
- Per-block incremental root on bloat10gf:
  - ~327 ms/block at 8a035b20 (~3.1k tx/s) versus ~37 ms at f0fc658e (~9.2k tx/s) (`docs/PERF.md:222`).
  - Later root_us p50 ~41-51 ms, p99 ~78-175 ms (`docs/PERF.md:224`).
  - Design target ~198 µs/tx → ~2 µs/tx serial plus ~5 µs/tx worker CPU (est., `docs/DISK_NODE.md:266-268`).
- Memory mode: 36 µs/tx with root 9 (`docs/DISK_NODE.md:582`); offline builder ~29 µs/tx with root 5.9 (`:601`).
- Per the Lessons page, disk2 headline numbers must come from the N=3 bench-box rows in `docs/REAL_STATE.md` (`:8-50` "Current"), not dev-georgios runs.

---
## (B) Correctness vs Rust tempo (reth)

**Correction to the brief:** `src-tl/dst/*` and `src-tl/oracle` / `oracle/` are NOT the state-root checkers.
- `src-tl/dst/store.tl:1-3` is the tl0 program-invariant DST's "PoolCells" store.
- The oracle gate (`tests/oracle/run.sh`) replays recorded Rust-reference traces of precompile programs (`tests/oracle/*.trc.gz`). It uses the live `tl-ref` only if built (`TL_REF`, needs cargo).
- Rust-derived state-root references are: `oracle/src/bin/tl-trie.rs` (alloy-trie HashBuilder, "the root Tempo and reth compute"), recorded `tests/store/vectors/alloy_trie_roots.txt` and `state_roots.txt`, and real block headers' stateRoot.
- The store DST modes are in `src-tl/store/drivers/v2_dst.tl:1630-1742`: d c x D C X U V u K A Y. Mode `'w'` exists only in `store/drivers/trie_db_dst.tl:863` (a wide-trie test of the v1 trie_db).

| Harness | Compares | Reference | Command | Time | Needs |
|---|---|---|---|---|---|
| `tests/store/run.sh` (GROUP=store) | mpt.tl and state_root.tl vs TrieTests JSON, genesis roots, trie_dst incremental vs batch, state DST, trie_db DST, KV crash DST | TrieTests, `state_roots.txt`, recorded alloy-trie roots; live tl-trie if built (ORACLE=off skips, `:79-83`) | `TL0C=seed/tlc ORACLE=off JOBS=2 sh tests/store/run.sh` (SHARD=i/n, KV_DST, V2_DST, V2_ROOT env) | CI runs 2 shards; minutes (est.) | seed compiler. Cargo optional |
| `tests/store/v2_dst.sh [SEEDS=4] [BLOCKS=60]` | v2 vs model over simdisk: every staged root vs mpt_mem of the model from scratch; reads; power loss (c/C), bit rot and misdirected writes (x/X); WAL/delta (D/C/X); kept roots (U/V/u); canaries (`v2_canary` 1-4, `v2w_canary` 1-14, 17-23, 30); power loss at every op of a finalize | `store/mpt_mem.tl` model | `sh tests/store/v2_dst.sh 4 60`; single: `ONE="D 1 60 2 1" sh tests/store/v2_dst.sh` (`:50-54`) | not documented (est. minutes) | tl only |
| `tests/store/v2_root.sh` | roots at R=1..8, buckets 0/4/2, preimages, chunk=3, lost worker, root-ahead modes A/Y with mutants, serial `v2r_use_ref` | mpt_mem; on a real file every committed root vs tl-trie (alloy-trie) unless ORACLE=off | `sh tests/store/v2_root.sh` | n/a | tl; cargo optional |
| `tests/store/v2_import.sh` | v2 parallel import vs v1 import: same root, dump-lines byte-identical, canaries | datadir v1 (checked vs Rust model by datadir.sh) | `sh tests/store/v2_import.sh` | n/a | tl |
| `tests/store/v2_kill.sh` | SIGKILL during M2/WAL: reopen = last ack or next; forked readers; adoption canaries | model | `sh tests/store/v2_kill.sh` | n/a | tl |
| `tests/store/state_dst.sh [300 40 3]` | state.tl incremental vs `state_root_full`, EIP-161, destroy, slab-full, canaries | replay model, genesis roots | `sh tests/store/state_dst.sh` | n/a | tl |
| `tests/store/datadir.sh` | datadir tool roots v1 (v2 with DATADIR_V2=1) | `datadir_oracle.py` model of Rust's semantics via node_state_full (`:5-12`) | `bash tests/store/datadir.sh` | ~10 s, 1 core | python3 |
| **`tests/node/state_disk2/run.sh [4] [400]`** | disk2 vs full on one genesis + TEMPOSB dump: random-parent overlay workload, checkpoints/reverts/seals/aborts/drops/commits, a 1,048,576-write block, destroys; every R (root) and C (commit) line alike plus the store's own root; 48 pipelined blocks (≥40 finalize from the kept root); restart; SIGKILL; 1 MiB cache eviction; no-preimage exit 97 (`:1-30`) | STATE_FILES=full (in-memory MPT) | `bash tests/node/state_disk2/run.sh 2 300` | n/a | python3, bash |
| `tests/node/state_disk/run.sh` | same for v1 disk vs full | full | `bash tests/node/state_disk/run.sh 2 200` | n/a | python3 |
| `tests/node/state_full/run.sh <tlc> [blocks.txt]` | node_state_full on presto/moderato genesis: alloc root, 500 seeded steps (full recompute every 50th), stacked blocks, 1,048,576-write block; canaries 1,2 must fail; TIP-1108 roots vs alloy-trie; node_import with parent-root check each block (`:1-24`) | genesis roots, state_root_full, alloy-trie recorded roots | `sh tests/node/state_full/run.sh <tlc>` | n/a | tl |
| `tests/node/run.sh <tlc>` (GROUP=node) | every node driver over pinned real-chain vectors; all summary lines (state_root, receipts, gas, bloom per block) must equal `tests/node/expected.txt` exactly (UPDATE=1 rewrites) | **recorded real headers** in `tests/node/vectors` plus golden `expected.txt` | `TL0C=seed/tlc sh tests/node/run.sh tests/crypto/tlc.sh` | three shards of ~6 min each (`test.sh:577`) | none |
| `tests/node/difffuzz/run.sh <tlc>` | random tx streams built by the tl builder; the full-state follower imports sequentially, under TL_PAR and under TL_PARX: all_ok (gas, receipts root, bloom, state root as built) and identical blk lines; EXTRA follower binaries can be added | self-consistency only (builder vs follower vs parallel). **No Rust** | `sh tests/node/difffuzz/run.sh seed/tlc` (6 seeds; 48 with TL_HEAVY=1) | n/a | none |
| `tests/node/replaybox/run.sh <tlc>` | box-run.sh replays presto blocks 1..39 from pinned genesis through `scripts/node-replay/run.sh` (SENDERS=2) against a **stand-in RPC**; every block all ok; snapshot resume | pinned R-lines | `sh tests/node/replaybox/run.sh <tlc>` | n/a | none |
| `tests/node/build_bench/run.sh <tlc>` (val_full) | offline builder: all 1,800 txs built, then the full-state follower imports the built chain and checks every state root (check all_ok=1); pipelined, deferred-sealing, crash variants | builder's roots vs follower recompute | `sh tests/node/build_bench/run.sh <tlc>` | n/a | none |
| `tests/bugrev/run.sh` | re-introduced past bugs must fail (docs/BUGS.md); includes v2_dst ONE= cases | n/a | `sh tests/bugrev/run.sh` (ONLY=name) | runs unconditionally (`test.sh:489`) | none |
| `scripts/node-replay/run.sh <tlc> <rpc> [last\|head] [follow]` | from-genesis replay; **each block's state root, receipts root, bloom, gas vs the real header**. Compare is `state_root(tmp)` vs `imp_p_state_root` (`node_follow.tl:630`, `node/import.tl:5692`), plus `state_begin_block(num, parent root)` (`import.tl:5156`). Env ROOT_EVERY (default 1), EVERY, SNAP, SENDERS, NET, BIN | real headers from an RPC | `scripts/node-replay/run.sh seed/tlc https://rpc.tempo.xyz head 0` | docs: mainnet to 48,997,119 in 50 min (ARCHITECTURE.md:~4317; REAL_STATE.md:46) | **network RPC**, box |
| `scripts/storage/replay.sh tempolang mainnet` | "replay" scorecard axis: K mainnet blocks after the snapshot from local files; all_ok must equal K | recorded headers | `COLD=1 MEM_CAP=24G scripts/storage/replay.sh tempolang mainnet` | n/a | bench box + `$SD/mainnet` dataset; node_follow for tempolang; reth/zempo unsupported without REPLAY_CMD |
| `scripts/storage/run.sh <ds> "import disk" <impl>` / load | import and load rows (REAL_STATE.md:8-50), Rust vs tempolang@disk2 | Rust tempo 1.19.0 | `sh scripts/storage/run.sh bloat10gf load tempolang@disk2` | 90 s cold + 90 s warm | bench box, txgen, Rust binary |
| `scripts/mixnet/check.sh` (+ up.sh, soak.sh, tl-audit.sh) | cross-client block hash and stateRoot at sampled heights among tempo, zempo, tl-follow (state=ok + fin=ok/desc), tl-validator (`F` digests, own RPC stateRoot with TL_HTTP=1); tl-audit checks every finalized digest vs a tempo node | live Rust tempo and zempo in a mixed devnet | `scripts/mixnet/up.sh` (VALS/FOLS), then `scripts/mixnet/check.sh` (exit 1 on mismatch) | rust-follow-check SECS default 330 | Rust tempo (and zempo) binaries, boxctl box |
| `tests/oracle/run.sh` (GROUP=oracle) | precompile programs on interp.tl and gen.tl native code vs recorded Rust traces; trace mutator; planted mutants | `tests/oracle/*.trc.gz` | `bash tests/oracle/run.sh` (SHARD, TL_HEAVY, TL_REF) | CI-sharded | none. Not a state-root check |

### test.sh groups (`scripts/test.sh:17-30`, dispatch `:489-787`)
- `core drivers tv lang2 evm oracle` (not state/store).
- `node` runs `tests/node/run.sh` (`:589`) plus per-dir tests (`:616-640`): difffuzz, replaybox, par, snap, snapconv, state, mixnet*, val_rpc, etc. `state_full` and `fee` are separate groups (`:633`). SHARD=i/3 via `nshard` (`:577-587`).
- `store` runs `tests/store/run.sh` (`:646`).
- `disk` runs `state_disk/run.sh 2 200` and `state_disk2/run.sh 2 300` (`:780-782`); needs python3.
- `val_full` runs val_full, par (`:681-690`), build_bench (`:697`) and synth (`:711`).
- `sync_bench fin_follow`; `tlnet bloat rpconly` only when named. bugrev runs always.

---
## (C) Must-not-regress paths and the bar for a new mode

**Guards for `STATE_FILES=full`:**
- `GROUP=store`: trie_dst, mm_pool, state_dst, state_crash/kill, keccak_test.
- `GROUP=state_full` (canaries 1 and 2).
- `GROUP=node`: `tests/node/run.sh` vs `expected.txt`; difffuzz; par (TL_PAR/TL_PARX vs sequential, builds full at `tests/node/par/run.sh:111`); replaybox; snap; snapconv.
- `GROUP=val_full`: val_full, par, build_bench, synth (200-block heavy replay, all roots matched).
- Off-CI: full mainnet replay `scripts/node-replay/run.sh` and the mixnet check.

**What a new mode (`disk3`) needs before it is called correct** (mirror disk2):
1. Plug in behind `state.tl`/`state_full.tl`: `st_persist_root`, `st_persist_block`, `st_persist_abort` and the `ST_BK_*` back-calls (`state.tl:56-70`), plus overlay positioning (ovl_*/sf_*) semantics. Add an `STATE_FILES` branch in `sources.sh`.
2. Differential vs full: clone `tests/node/state_disk2/run.sh` (and `state_disk/build.sh`). Identical R/C lines on the overlay workload including the 1,048,576-write block, restart, SIGKILL, small cache budget. Wire into `GROUP=disk`.
3. A store DST like `v2_dst.sh` (power loss at every op, bit rot, mutation canaries that must fail) and a `v2_root.sh`-style root differential vs mpt_mem and alloy-trie at several parallelism levels. Any speculative or ahead reuse needs directed stale-base tests with mutants.
4. Real-block proof (strongest bar). Replay N real blocks with every state root equal to the recorded header: `scripts/storage/replay.sh` (K blocks, all_ok=K) or `scripts/node-replay/run.sh` with ROOT_EVERY=1. Pick N to span an epoch boundary (21,600-block DKG check, `import.tl:5168-5183`), TIP-20/DEX heavy blocks and destroys. Also keep `tests/node/run.sh` `expected.txt` unchanged and run difffuzz with the new follower as an EXTRA binary.
5. Throughput claims: N=3 bench-box rows in `docs/REAL_STATE.md`, on the milestone's latest commit (Lessons page).
6. Optional: `scripts/mixnet/check.sh` against live Rust tempo.

**Encodings to keep byte-identical:**
- Account leaf RLP[nonce, bal, sroot, codehash] plus the TIP-1108 ext `0xa1 00||cc32` when cc≠0 (`state_root.tl:~64-70`, `state.tl:1627`).
- Zero slot = delete; slot value is minimal-BE RLP.
- Empty-trie root = keccak(0x80).
- Keys are keccak(addr) and keccak(slot).
