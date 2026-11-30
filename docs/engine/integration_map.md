# Integration map: what a new tempolang storage engine + node pipeline plugs into

Author: agent 3 (integration mapper), engine swarm.
Tree: tempoxyz/tempolang origin/main = `4f98d3668e0d2b744e0738eec17cfe913216e2e2` (2026-11-26), worktree `~/wt/intmap`.
All `path:line` refs are repo-relative at that commit. Numbers say where they come from; "(est.)" marks guesses.
Timings marked "Hand" were measured by me on this shared hosted Hand (AMD EPYC 9555, 5 vCPU visible, 30 GB, load avg ~1 at the time); they are build/test wall times, never throughput results.
Detail appendices (written by two helper agents I spawned and spot-checked): `~/engine/intmap_part_roots.md` (roots + correctness harnesses, reproduced as Appendix A) and `~/engine/intmap_part_lang.md` (tl0 concurrency, codegen, units/sessions, reproduced as Appendix B).

---

## 0. The decision-relevant picture in one screen

- **There are four stacked state layers on the hot path today**, and a new engine can replace any of the lower three:
  1. exec's own per-block world state `src-tl/exec/state.tl` (sx_* dense account indices, open-addressing slot table, journal; `exec/state.tl:1-50`), filled lazily by misses (`exec/tempo.tl:2103` tp_miss_acct, `:2245` tp_miss_slot) and written back after each tx or once per block batch (`exec/tempo.tl:2552` tp_write_back, `:2799` tp_bat_begin). Precompiles go through the same tables (`node/handler.tl:261` hd_sload -> sx_sfind).
  2. The `state_*` seam: `node/state_api.tl:12-25` forwarders (inlined) to the backend's `bk_state_*`; plus the non-forwarded backend symbols `state_checkpoint/state_revert/state_root/ovl_*/...` (full list: what `node/state_store.tl` defines).
  3. tl-store's record tables + journal + overlays: `store/state.tl` (st_*) under `node/state_full.tl` (block stacking, candidate overlays ovl_*, eth_getProof history). In full/disk/disk2 modes these are always linked.
  4. The persistence/back-end hook `st_back(op, x, y, z)` with ops `ST_BK_ACCT..ST_BK_IDLE` (`store/state.tl:56-70`), plus `st_persist_root / st_persist_block / st_persist_abort`. disk2 implements these in `node/state_disk2.tl:419, 673, 691, 831` over `store/v2*.tl`.
- **Cheapest seam for a new engine**: layer 4 (a `node/state_disk3.tl` defining st_back + st_persist_* + sb_store_load/sb_store_root, selected by a new `SF_DISK=3` branch in `node/sources.sh:125-152`). It inherits every overlay/journal/history semantic from state.tl + state_full.tl for free and is already differential-tested against full by `tests/node/state_disk2/run.sh`. Its cost: every read still pays exec-table miss -> state_api -> state.tl hash probe -> st_back; every write is listed via ST_BK_DIRTY_* and re-staged at root. **For 10 us/tx serial, the realistic seam is layer 2** (own bk_state_* + state_root + ovl_* like `state_store.tl` does), or even below exec (feed exec's sx tables directly), because state.tl's tables and journal are a second copy of exec's.
- **Who owns the 110-170 us/tx today** (REAL_STATE "Build bench to load", `docs/REAL_STATE.md:3490-3606`, dev-georgios perf, so ratios only): main thread 107.7 us/tx in bench mode B = execution 68.1 (nonce precompile ring/seen slot reads 20.7, write-batch root-ahead 18.5, block root 10.1, rest of transfer ~18.8) + selection 16.5 + seal 7.7 + finalization 6.5 + other 8.9. With the (unlanded) resident nonce ring: 168.6 -> 136.0 us/tx (`docs/REAL_STATE.md:3650-3708`; busier host). Protocol-nonce build bench: 11.4-12.8 us/tx execution, 14.7-17.3 build (`:3384-3413`, `:3511`).
- **Concurrency**: tl0 has **no threads, no atomics, no fences, no CAS**; everything off-thread is a fork()ed process talking over MAP_SHARED memory mapped before the fork, single-writer words under x86 TSO, futex (syscall 202) for sleeping, pipes/socketpairs for some handshakes (Appendix B A0-A4; `docs/DISK_NODE.md:439-441, 550-558`). Shared pointers only work in regions mapped before fork (arena is MAP_PRIVATE, 16 GiB, `src-tl/tl0c/gen.tl:29`).
- **Typestate**: sessions/units/sealed are zero-cost and already used on the storage path (`session Blk` `store/v2_wal.tl:52-64`, `Merge`, `V2MJob`, `V2Pin`, `V2rRound`; `session Build` `node/propose.tl:2726-2729`). Tokens are per-process u64s: they cannot cross a fork or live in shared rings (Appendix B C4).
- **Gates**: bootstrap 16 s, scorecard --check 158 s, meter --check 142 s, GROUP=disk 59 s, all on this Hand (section 7). docs/scorecard.txt caps hand-written lines (45,634), trusted fns (950), forwarders (90), legacy files (40); **new store code must be checked tl0 (no `@legacy;`)** and every `@trusted` function needs a row in ARCHITECTURE.md's trusted table (meter).
- **Benchability**: a mode is benchable when (a) `sources.sh` links it from `STATE_FILES=<mode>`, (b) `scripts/node-devnet/build-validator.sh:16` passes the value through (today it maps anything unknown to full!), (c) `scripts/harness/pack.sh:27-32` ships the matching datadir tool and a format marker, (d) `scripts/harness/tl-datadir:79-86` / `scripts/harness/tempo:298` recognise the format, then `TL_FRONT_<LABEL>=bundle sh scripts/storage/run.sh bloat10gf "import disk" tempolang@<label>` and `load`/`buildbench.sh` work unchanged (section 8).

---

## 1. The state interface the executor calls, and how STATE_FILES picks the implementation

### 1.1 Call chain from a transaction to storage

```
handler.tl:1463 exec_tx(tx, sender, env)                          (node lane)
  -> exec/node_adapter.tl:437 na_exec_tx -> exec/tx.tl (tx_run, sealed TxValid)
     -> exec/state.tl sx_* tables (per block; dense account index, slot hash table, journal)
        miss -> exec/tempo.tl:2103 tp_miss_acct / :2245 tp_miss_slot / :2358 tp_miss_has_storage
             -> exec/tempo.tl:249 tp_if_account / :255 tp_if_sload   (@trusted forwarders)
             -> node/state_api.tl:15/17 state_account / state_sload  (inlined forwarders)
             -> bk_state_account / bk_state_sload:
                  full|disk|disk2: store/state.tl:1179 / :1232 (record tables; miss -> st_back(ST_BK_ACCT|ST_BK_SLOT))
                  witness (default): node/state_store.tl:409 / :439
        write-back after each tx, or once per block (tp_bat, import.tl:4991 imp_block_writeback picks):
             exec/tempo.tl:2552 tp_write_back -> state_destroy / state_set_account / state_set_code / state_sstore
             -> store/state.tl:1204 / :1347 / :1259 (journaled) -> st_dirty_a/s (:1040/:1062) -> st_back(ST_BK_DIRTY_*)
  Precompiles: node/pc.tl:217 np_sload / :243 np_sstore -> handler.tl:261 hd_sload / :284 hd_sstore -> sx tables (same miss path)
```

### 1.2 Every function in the seam and its contract

Front: `node/state_api.tl:12-25` (14 forwarders, linked ahead of precompiles and exec so tl0c inlines them; `node/sources.sh:192-198`). Contracts are in `node/iface.tl:169-250`; the complete symbol set a backend must define is what `node/state_store.tl` defines:

| Function | Contract (iface.tl unless noted) | full/disk/disk2 impl |
|---|---|---|
| `state_begin_block(number, parent_root32)` | opens a block's write set on the parent whose root is parent_root32; a stacked call checks the parent root against everything applied so far | `state_full.tl:230` (stacks on `store/state.tl:1161 st_begin_one`, which computes `state_root` and compares) |
| `state_account(addr20, bal32, codehash32)` | sets `if_nonce`, writes balance and code hash; missing reads nonce 0, balance 0, keccak("") (`iface.tl:173-176`) | `store/state.tl:1179` |
| `state_set_account(addr20, nonce: Nonce, bal32, codehash32)` | journaled; keeps the config commitment | `state.tl:1204` |
| `state_sload(addr20, slot32, out32)` / `state_sstore` | storage word, zero when unset; zero store deletes | `state.tl:1232` / `:1259` |
| `state_code(codehash32)` / `state_set_code(addr20, code, len)` | sets `if_code/if_code_len` | `state.tl:1291` / `:1347` |
| `state_config_commitment` / `state_set_config_commitment` | TIP-1108 account extension, IF_INVALID on a malformed parent extension, fork-gated by `if_state_hf` (`iface.tl:184-209`) | `state.tl:1390` / `:1403` |
| `state_destroy(addr20)` | delete account + all storage, journaled, parent storage not resurrected (`iface.tl:220-228`) | `state.tl:1433` (disk2 needs slot preimages or exits 97: `state_disk2.tl:15-20`) |
| `state_exists` / `state_has_storage` | 0/1 values, not statuses (EIP-161, EIP-7610) (`iface.tl:230-242`) | `state_full.tl:253` / `:261` |
| `state_checkpoint()` / `state_revert(cp)` | journal length / undo to it | `state.tl:1477` / `:1482` |
| `state_root(out32)` | root after the block's writes; cached until a write | `state.tl:1512` (`st_pmode==1` -> `st_persist_root`) |
| `state_commit()` / `state_abort()` | make all stacked pending blocks the parent / drop them | `state_full.tl:912` (files history, then `st_commit_one` `state.tl:1536`) / `state.tl:1560` |
| `ovl_head/open/seal/drop/commit/home/has/nth/max/on` | candidate-block overlays for the voter (`state_full.tl:19-49`): open = position the state at a parent; seal = keep the open block as overlay d32; commit = make it (and ancestors) committed; home = back to committed head | `state_full.tl:621 ovl_commit`, `:755 ovl_home` ... |
| `ovl_dump/load/mirror*/ws_apply` | write-set mirror for persistent TL_PAR (vpx) workers and the split mempool process (`node/vpx.tl:11-17`, `node/spv.tl:1-12`) | state_full.tl |
| `state_fork_skip`, `state_cow_own`, `st_x_on/st_q_*`, `st_nocow_set` | fork hygiene for workers/speculative builder | `state.tl:1500-1507` |
| `state_hint_find/set/info` | record hints for TL_PAR replays | `state.tl:545-565` |
| `prestate_reset/account/slot`, `witness_node` | genesis A/S lines; W lines (witness mode only) | `state_full.tl:154-226` |
| `sb_store_load(path)`, `sb_store_root(path, dst)`, `sb_store_*` stats | the node input's F line opens a store (`state_full.tl:1963-1988 prestate_load_file` -> sb_store_load) | `state_disk2.tl:900, 942` |
| `st_back(op,x,y,z)`, `st_persist_root/block/abort` | persistence hook under state.tl (layer 4) | `state_disk2.tl:831, 419, 673, 691`; memory mode: `store/state_kv.tl:204, 273, 365` / `drivers/state_kv_stub.tl` |

`st_back` ops (`store/state.tl:56-70`): `ACCT` (fill an account record from the store, negative-cached), `SLOT`, `LOADALL` (every stored slot of an account being destroyed), `CODE`, `DIRTY_A/DIRTY_S/NEWCODE` (list what changed since last commit), `FINAL(block)` (the state as it stands is final: called from `state_full.tl:630` inside ovl_commit), `BLOCK` (store's committed block), `WARM` (v1 only), `IDLE` (after a commit: disk2 may empty its tables, `state.tl:1556` -> `state_disk2_ev.tl:270 sd2e_idle`).

### 1.3 Build-time selection (no runtime polymorphism)

A tl0 program is a concatenation of files; the build list decides the implementation (Appendix B, "Comptime"). `src-tl/node/sources.sh`:

- unset: `ST=node/witness.tl node/state_store.tl` (witness-backed sparse MPT, the stateless follower) `:165`.
- `full`: `store/mpt_mem.tl store/state.tl [drivers/state_kv_stub.tl] node/state_full.tl node/store_load_stub.tl` + generated `sf_exec_full()` `:128-163`.
- `disk` (`SF_DISK=1`): full + `kv_rng filedisk uring filedisk_batch kv trie_db eng eng_layers eng_file warm node/state_disk.tl` `:143-146`.
- `disk2` (`SF_DISK=2`): full + `pages v2_index v2 v2_root v2_delta v2_wal v2_merge v2_file v2_wal_file node/state_disk2{,_kept,_ev,_rd}.tl` `:147-148`; and `store/mpt.tl` is moved ahead of the state files so its span accessors inline into the store's hot paths `:166-178`.
- Front: `STATE_API` defaults to `node/state_api.tl`; the follower's tracing overlay sets it empty and links `node/rpc_trace_state.tl` `:192-198`.
- Rule kept so far: new mode files link **only** into their mode, so the full validator and follower stay sha256-identical (`docs/DISK_NODE.md:661-663`).
- To add `disk3`: one more `SF_DISK=3` branch here; `scripts/node-devnet/build-validator.sh:16` (whitelists disk/disk2, else forces full); `tests/node/state_disk/build.sh` (differential builds); `scripts/node-build/build.sh:7-9` (offline builder; passes STATE_FILES through); `scripts/scorecard.sh:108-156` (builds the disk/disk2 seams so they cannot rot unnoticed; add disk3).

---

## 2. State roots and correctness against Rust (summary; detail in Appendix A)

- **Entry**: `state_root(out32)` `store/state.tl:1512`. Memory mode: `st_sync` (`:1649`) puts dirty slots into per-account `mpt_mem` tries, `mm_flush_run` hashes dirty nodes by height with one `keccak256_many` per height, then the account trie (`store/mpt_mem.tl:737`). Nodes live in an 8 GiB RAM pool with cached child refs. Persisted mode (`st_pmode==1`): `st_persist_root` `node/state_disk2.tl:419` -> `sd2_stage` (`:355`, hashed keys `v2_put_account_h`/`v2_put_slot_hh` `store/v2.tl:2072/2137`) -> `v2_root_pending` `v2.tl:2868` -> `v2r_roots` `store/v2_root.tl:3082` over R=8 persistent forked root workers (socketpair dispatch, MAP_SHARED jobs, static key-byte partition; `docs/DISK_NODE.md:278-358`).
- **Where trie nodes live in disk2**: nowhere below bucket depth D. FA/FS pages hold leaves; per-trie summaries above D are in RAM (80 B each), level D on TT pages; a dirty bucket is rebuilt from its leaves (`docs/DISK_NODE.md:118-139, 706-760`).
- **Keccak**: `st_keccak256` `store/mpt.tl:40` (JIT'd keccak-f when `k_jit_fn` set), batched `keccak256_many` `crypto/keccak.tl:267` (8-way AVX-512 via `crypto/x86_jit.tl`).
- **Root-ahead**: `sd2_ahead` `state_disk2.tl:782` notes listed slots every `SD2_AHEAD=256` listings and plans changed buckets on the root workers during execution; reuse only on byte-identical leaves over the same base (`docs/DISK_NODE.md:359-392`). On the main thread it costs ~17-31 us/tx under expiring nonces (`docs/REAL_STATE.md:3540, 3690`).
- **One root per block**: kept layers (`node/state_disk2_kept.tl`, `v2_keep_root` `store/v2_wal.tl:1158`), finalization from the kept layer without re-rooting (`v2_finalize_kept` `v2_wal.tl:1841`) (`docs/DISK_NODE.md:890-938`).
- **Correctness vs Rust**: the roots are byte-compared, never "similar":
  - real headers: `tests/node/run.sh` (pinned vectors, `tests/node/expected.txt`), `scripts/node-replay/run.sh` (from-genesis replay against an RPC, every header's stateRoot; `import.tl:5440-5442` `E_STATE_ROOT`), `scripts/storage/replay.sh` (K mainnet blocks after a snapshot), `tests/node/replaybox` (stand-in RPC);
  - alloy-trie: recorded `tests/store/vectors/alloy_trie_roots.txt` / `state_roots.txt`, live `oracle/src/bin/tl-trie.rs` when cargo is available;
  - in-tree reference: `mpt_mem` from scratch / `state_root_full` `state.tl:2400` (store DSTs: `tests/store/v2_dst.sh` modes d c x D C X U V u K A Y, `v2_root.sh`, `v2_kill.sh`);
  - cross-mode: `tests/node/state_disk2/run.sh` = disk2 vs full on the same genesis+dump: every R (root) and C (commit) line identical through a random-parent overlay workload, a 1,048,576-write block, restarts, SIGKILLs, eviction (header `tests/node/state_disk2/run.sh:1-27`);
  - cross-client live: `scripts/mixnet/check.sh` (tempo, zempo, tl in one devnet).
  - Note: `src-tl/dst/*` and `oracle/` are language/precompile harnesses, not root checks (Appendix A B).

---

## 3. Per-block lifecycle in disk2: who does what, and where the time goes

### 3.1 Processes (a lone disk2 validator, as loads run it)

| Process | Created | Does | Talks via |
|---|---|---|---|
| **Validator (consensus) process, main thread** | the node | consensus loop (drivers/sx_validator.tl), selection, execution, roots (as worker 0), seal, finalization, store owner (only process that commits: `sd2_pid` `state_disk2.tl:908`) | everything below |
| Split mempool process (`TL_SPLITVAL=1`, default for a disk2 bundle `scripts/harness/tempo:293-298`) | fork at node_start (`node/spv.tl:77` spv_start) | RPC listener, front workers, gossip intake, sender recovery, admission (rpc_pool `pl_exec` on its own state copy, as a forked v2 reader `node/state_disk2_rd.tl` over reserved slot `sd2_rslot` `state_disk2.tl:920-923`) | MAP_SHARED rings gin/ready/state (`node/val_rpc.tl` spv_rput/rget); validator drains with `spv_pump` `spv.tl:183` (1.5 ms slice `SPV_PUMP_US`) |
| RPC front workers (up to 32 over a disk store) | clone(CLONE_FILES) `node/rpc_workers.tl:543` | decode, ecrecover | shared rings, futex |
| Root workers x7 (+ main = 8, `TL_V2_ROOTW`) | forked once (`store/v2_root.tl:1590 v2r_start`) | bucket rehash rounds and root-ahead rounds | SOCK_SEQPACKET socketpair + MAP_SHARED job/leaf/result regions |
| Merger | fork per merge at 32 layers / budget (`store/v2_merge.tl:479 v2m_fork`) | layers -> CoW pages, fsync, superblock flip; parent adopts (`:945 v2m_adopt`) | wait4 status; shared delta-layer arena |
| WAL syncer | fork at first finalize (`store/v2_wal_file.tl:137-260`) | fdatasync of wal.v2 | two pipes (8-byte request, 1-byte status) |
| Speculative build child (`pr_fork` `propose.tl:3600`) | per block when TL_SPEC and the pool allows | builds the next block in a CoW child; **loads never take it** (pre=0 in every load block, `docs/REAL_STATE.md:3382-3392`) | overlay handed back |
| TL_PAR / vpx workers | forked once (`node/vpx.tl:1-48`) | verify peers' blocks; **not used for a lone validator's builds** (TL_PAR_BUILD 0; `docs/REAL_STATE.md:1036-1043`) | write-set mirror ring + futex |
| (branch only) nonce-ring builder `sd2h_*` | fork at open (wip/v2core-nring-land 042d3272) | reads ring+seen set into a shared mapping | `nd_shm` mapping + wait4 |

### 3.2 One block, in code order (main thread)

1. **Pace and propose**: `node_propose` `node/val_glue.tl:3555` (mp_poll, pacing `VG_BLOCK_MS=400` `:207`, build deadline `VG_BUILD_MS=300` `:171`) -> `vgl_vt_node_propose` `:4615` -> `vt_node_propose` `propose.tl:3726` -> session `Build`: `pr_begin` `propose.tl:2734` then `pr_end` `:3174`.
2. **Position the state at the parent**: `pr_at_parent` `propose.tl:2681` (verifies/reapplies missing ancestors, `vt_node_verify` `voter.tl:990`; overlays via `ovl_open`).
3. **Intake / classification**: arrivals were pumped from the mempool process (`spv_pump`); `pr_preclassify` `propose.tl:2132` between blocks; `pr_classify` `:714` per entry (expiring-nonce lanes, seen[hash] read).
4. **Selection**: `pr_select` `propose.tl:2180` (lanes, cap `pr_selcap`), reads seen slots through the state (store misses).
5. **Execution**: `pr_build` `propose.tl:2441` -> `imp_execute(0)` `import.tl:1667` -> `imp_execute1` `import.tl:5004`: `tp_bat_begin(imp_block_writeback(...))` (`:5060`), sender batch, `imp_pre_execution`, `state_begin_block(number, parent_root)` (`:5160`), `exec_block_begin`, per tx `exec_tx` (`:5324`) or TL_PAR replay `imp_px_exec` (`:5310`), `imp_receipt_put`, `exec_block_end`. Writes flow as in 1.1; each slot listing calls `sd2_ahead` (root-ahead).
6. **Roots**: still inside imp_execute1 in build mode: receipts `trie_root` then `state_root(imp_root)` (`import.tl:5397-5405`) -> `st_persist_root` -> stage + `v2_root_pending` on the root workers; then transactions root `pr_root` `propose.tl:2396`.
7. **Seal**: `pr_seal_t` `propose.tl:2663` -> `pr_seal` `:2612`: `pr_block` header, `imp_header_alone/imp_header_parent`, `vt_node_keep`, `ovl_seal(out)` (kept overlay), `vt_rx_save`, `vt_rewind`. The rooted batch becomes a **kept layer** (`st_persist_block` `state_disk2.tl:673` -> `sd2_keep` -> `v2_keep_root`).
8. **Finalize** (when the certificate arrives, between proposals): `node_finalized` `val_glue.tl:3831` -> `vt_node_finalized` `voter.tl:1377` -> `vt_fin_ovl` `voter.tl:1309` -> `ovl_commit` `state_full.tl:621` -> `st_back(ST_BK_FINAL)` `:630` -> `sd2_final` `state_disk2.tl:711`: from the kept layer (`sd2_final_kept` -> `v2_finalize_kept` `v2_wal.tl:1841`, no root) or re-stage + `v2_finalize` `v2_wal.tl:468` = WAL record append, fdatasync handed to the syncer, delta layer pushed into shared memory, merge forked at 32 layers; then `mp_seen` (mempool removal) and eth_getProof history filing (`sfh_file` `state_full.tl:839`).
9. **Commit/idle**: `st_commit_one` `state.tl:1536` -> `st_back(ST_BK_IDLE)` -> `sd2e_idle` (record-cache eviction under budget, `state_disk2_ev.tl:244-299`).

```mermaid
flowchart LR
  subgraph MP[mempool process TL_SPLITVAL]
    RPC[RPC + 32 front workers: decode, ecrecover] --> ADM[admission pl_exec on forked v2 reader]
  end
  ADM -- ready ring --> PUMP
  subgraph V[validator main thread: the serial chain]
    PUMP[spv_pump + pr_preclassify] --> SEL[pr_select / pr_classify] --> EX[imp_execute1: exec_tx x N, tp_bat write-back, sd2_ahead]
    EX --> ROOT[state_root: st_persist_root -> v2_root_pending]
    ROOT --> SEAL[pr_seal, ovl_seal, keep layer]
    SEAL -. next view .-> FIN[vt_fin_ovl -> ovl_commit -> sd2_final]
  end
  EX -- notes every 256 slot writes --> RW[root workers x7]
  ROOT -- rounds --> RW
  FIN --> WAL[(wal.v2) fdatasync on syncer]
  FIN --> DL[shared delta layers] --> MG[merger fork every 32 layers] --> PG[(state.v2 pages)]
```

### 3.3 Where the 110-170 us/tx goes

The brief's "disk2 ~7,220 cold vs Rust 23,954" is **not** in docs/REAL_STATE.md at 4f98d36; the newest bench-box rows there are m4-metal-large (EPYC 9254, direct NVMe) at main 5e0501a8: Rust 24,215 cold / 23,739 warm vs disk2 **6,751 / 6,760** tx/s, N=3 (`docs/REAL_STATE.md:223-241`). (23,954 appears only as an offline-builder figure in `docs/ARCHITECTURE.md:117`.)

Main-thread profile per included transaction (perf -g 499 Hz on dev-georgios; ratios valid, absolute numbers not results):

| us/tx | A: build bench, protocol nonces | B: build bench, expiring nonces | C: B + RPC intake | D cold: load.sh | Source |
|---|---|---|---|---|---|
| Total main thread | 26.3 | 107.7 | 110.3 | 111.7 | `REAL_STATE.md:3531-3542, 3578-3587` |
| Execution (imp_execute1) | 13.6 | 68.1 | 71.6 | 68.5 | same |
| - nonce precompile ring/seen slot reads (hd_sload -> v2_slot) | 0 | 20.7 | | | `:3535` |
| - write-batch root-ahead (tp_bat_flush, st_dirty_s, sd2_ahead) | 1.5 | 18.5 | | | `:3536` |
| - block root (st_persist_root) | 1.5 | 10.1 | | | `:3537` |
| - rest of transfer (handler, TIP-20, receipts) | ~10.6 | ~18.8 | | | `:3538` |
| Selection (pr_select, pr_classify; seen reads 7.3) | 3.2 | 16.5 | | | `:3539` |
| Seal (pr_seal) | 2.0 | 7.7 | 9.0 | 11.4 | |
| Finalization | 2.5 | 6.5 | 6.0 | 8.1 | |
| Preclassification | | | 3.1 | 6.3 | `:3583` |
| Kernel | | | 11.6 | 7.5 | `:3586` |
| Other (consensus, pacing) | 5.1 | 8.9 | | | |

- Store reads cost CPU, not device time: warm phase reads 81-926 B/tx and still executes ~77 us/tx (`REAL_STATE.md:3523-3527`); a 512 MiB owner page cache lost (`:3607-3638`).
- Resident nonce ring + seen set (branch `wip/v2core-nring` 40217551, landing branch `wip/v2core-nring-land` 042d3272, `node/state_disk2_hot.tl`): main thread 168.6 -> 136.0 us/tx, nonce precompile 32.3 -> 10.5, v2_slot 32.2 -> 7.8; root-ahead 28.1 and block root 16.9 then are the largest pieces (`REAL_STATE.md:3684-3697`).
- Moving root-ahead + root into a sealer process: execution 61 -> 33 us/tx but the node waited 99 ms per root vs 32 ms in-thread; floor = sealer root + restage 8-10 ms + import ~9 ms (1.7 MB/block). Parked (`REAL_STATE.md:3709-3773`). Conclusion recorded there: the root must leave the critical path entirely (block N+1 executes while N roots), which needs consensus/propose changes (`wip/seal2-defer` b980a989, per ~/engine/handoff_disk2.md).
- The in-memory node (STATE_FILES=full) on bloat1gf: 36 us/tx build (root 9), 16,927 cold tx/s vs Rust 30,678 (dev-georgios; `REAL_STATE.md:1014-1060`). It does not fit bloat10gf in 24 GB (~2.8 B RSS per dump byte, `:1024-1029`). So the shared path (select/exec/seal/finalize) is already ~1.8x behind Rust before any storage cost.

---

## 4. Concurrency primitives tl0 offers (summary; detail in Appendix B A)

- **No threads** (no CLONE_VM anywhere); `fork` (57), `clone(CLONE_PARENT|SIGCHLD)` (TL_PAR fork trees `node/import.tl:4377`), `clone(CLONE_FILES|SIGCHLD)` (RPC workers `node/rpc_workers.tl:543`).
- **No atomics/fences/CAS**: the intrinsic list (`src-tl/tl0c/lex.tl:131`) has load/store/syscall6/prefetch/mulhi/adc..., no lock-prefixed ops; protocols are single-writer-per-word under x86 TSO; StoreLoad hazards handled by detection+retry (page checksums, seqlocks) (`docs/DISK_NODE.md:550-558`, `store/v2_root.tl:27`). A JIT stub (mmap, store8 bytes, mprotect, `call2`) could emit `lock cmpxchg`/`lock xadd`/`pause` out of line (est.; nothing does today; Appendix B A0).
- **Shared memory**: `nd_shm` / `nd_mmap_shared` (MAP_SHARED|ANON|NORESERVE, `node/hex.tl:104-122`), memfd + MAP_FIXED over the arena (`store/state.tl:1890-1940, 2262-2290`), io_uring ring mmaps. Must be mapped before fork; never unmapped.
- **Sleeping/waking**: futex WAIT/WAKE (202, shared) on single-writer words (`import.tl:4046-4077` imp_px_pub/nap/bar; `rpc_workers.tl:618, 630`); sched_yield / nanosleep back-off.
- **Messaging**: SPSC rings in shared memory (spv gin/ready/state; vpx mirror ring 512 MiB); SOCK_SEQPACKET socketpairs (root workers); pipe2 (WAL syncer, import page ids).
- **io_uring**: `store/uring.tl` setup/enter (425/426), single-mmap SQ/CQ, IORING_OP_READ only, QD 64, one ring per process re-created after fork, pread fallback; sync batch API `ur_get_batch(fd, offs, bufs, n)` `:728`. Measured 303k random 4 KiB reads/s at QD64 vs 16k pread (task brief; `REAL_STATE.md:1166-1225`). Not wired into disk2 (`DISK_NODE.md:686-688`).
- **How existing forked workers communicate**: TL_PAR per-block workers (header array + per-worker 256 MiB record regions + control page with pids/done words + futex), vpx/fpx persistent workers (write-set mirror ring + control page), forked v2 readers (64-slot epoch pin table `v2_merge.tl:262-420`, seqlocked view on the delta control page `v2_delta.tl`), merger (fork, wait4, adopt), root workers (socketpair + shared job regions), WAL syncer (pipes). Rule from the brief and Lessons: forked block-execution workers need reader slots (`v2e_reserve` before fork, `sd2r_start`/`v2e_hold` in the child) and must be joined before root+seal.
- **Consequence for a 100k TPS design**: any parallel executor or pipelined root must be N processes over pre-mapped shared regions with single-writer ownership per cache line; no shared heap allocator, no work stealing without a JIT'd CAS, and fork costs page-table copies (persistent workers, CLONE_PARENT trees). Pointer-rich structures (state.tl records, mpt_mem nodes) are private to the process unless placed in a pre-fork shared region (as `v2_delta.tl`'s 16 GiB NORESERVE shared arena does).

---

## 5. Comptime, specialization, units, sealed types and session types (summary; detail in Appendix B B-C)

- **gen0** (`src-tl/gen0.tl`, 7,569 lines) is the tl-ledger -> tl0 emitter for checked precompile programs (e.g. `node/pc_lg_nonce.tl` line 1 "Generated by gen0 from examples/precompiles/nonce.tl"), counted as "proven" by meter/scorecard when regenerated byte-identically. It is not a general comptime facility and fits word/u256 cell logic, not page/record engines.
- **tl0 has no generics/macros/comptime**: specialization = consts folded at parse time (`tl0c/parse.tl:236-297`), per-build file choice (stub files), env-var switches, and runtime JIT (`crypto/x86_jit.tl`: encoders checked against GNU as). Inlining: a callee is inlined if defined earlier in source order, expanded body <= 128 tokens (<= 256 in a loop, IL_MAX 256), no typed `let x: T` (`tl0c/gen.tl:2754-2775, 2924-2934`). This is why `sources.sh` orders mpt.tl ahead of the disk2 store files.
- **Attributes**: `@total @trusted("..") @legacy; @span @pre @range @capacity @once @bound @run/@init @effect/@grant @after @roots @slots @must @rec` (`tl0c/safety.tl:139`, table in Appendix B).
- **Units / sealed**: `unit Gas;` ... (`exec/abi.tl:58-68`), `unit PdArmed = imp_pdeath until fork;` (`import.tl:4354`: a value stale after a fork, error 118), `sealed TxValid = tx_run;` (`exec/tx.tl:476`), predicate-sealed `sealed Tip20Addr = np_is_tip20(a20);` (`node/pc.tl:161`). Errors 110-119. For storage: `unit PageId; unit Epoch; unit LayerId; unit ByteOff;` and `sealed PageOk = pg_checksum_ok(p);` (Appendix B C1).
- **Sessions** (`tl0c/session.tl`, `docs/TYPESTATE.md`): states are u64 handles, consumed exactly once per path; errors 120-127; `parks/drain/outlives` for tokens parked in a global table (child pids). Applied on the storage/pipeline path: `Blk` (`store/v2_wal.tl:52-64`: Built -> Rooted -> Logged -> WalSync -> WalApplied -> Applied), `Merge`, `V2MJob`, `V2Pin` (`store/v2_merge.tl:15, 228, 240`), `V2rRound` (`v2_root.tl:1665`), `Build` (`propose.tl:2726`), `PxWorker`/`FxChild` (`import.tl:1747, 1796`).
- **How to use them on a new pipeline** (Appendix B C3): a `session BlockPipe { -> Intake by ..; Intake -> Selected; Selected -> Executed; Executed -> Rooted; Rooted -> Sealed; Sealed -> Committed; + an end path from each non-final state }` makes "sealed before rooted", "committed twice" and "dropped on an error path" compile errors; `fn bp_root(b: Executed, j: Joined) -> Rooted` with a `RdSlot { -> Reserved by v2e_reserve; Reserved -> Pinned by take; Pinned -> Joined by join; Joined -> by release; parks rd_pid; drain rd_exit; outlives; }` makes "root before the forked workers were joined" a compile error (the Lessons hazard). A `Batch { Open -> Staged -> commit | abort }` types write batches.
- **Limits**: intraprocedural; tokens cannot be globals/array elements except via `parks`; tokens cannot cross a fork (the child holds none; a reader mints its own from a plain slot id: `v2e_take(slot) -> Pinned` `v2_merge.tl:326`); inter-process protocols (ring handshakes, "this wait ends") are not expressible (`TYPESTATE.md:242`). So type each process's local lifecycle and hand over plain u64 block ids on rings.

---

## 6. Reusable primitives (paths, status, measured cost)

| Primitive | Where | Status | Notes / numbers |
|---|---|---|---|
| io_uring batched page reads | `src-tl/store/uring.tl:728 ur_get_batch`, `filedisk_batch.tl` (v1 glue), driver `store/drivers/uring_test.tl`, bench `scripts/storage/uring_bench.sh`, test `tests/store/uring.sh` | on main (ff43c289 per handoff), **unwired** in disk2 | 303k 4 KiB reads/s at QD64 vs 16k pread (brief; `REAL_STATE.md:1166-1225`). Reads only, per-process ring, sync API |
| Page format FS/FA/FP/TP + index entry, strict fences, checksums | `src-tl/store/pages.tl:1-40` (checked, no @legacy) | main | ~41.2 B/slot FS+FA on bloat1g (#763, `DISK_NODE.md:104-106`); datadir 6.91 GB for bloat10gf vs Rust 27.7 GB (`REAL_STATE.md:62`) |
| Page index + top table + bucket depth | `store/v2_index.tl`, `store/v2.tl` (`v2_account` `:1672`, `v2_slot` `:1684`, `v2_code` `:1723`) | main | 24 B index entries; summaries 80 B in RAM; open 2.8-3.5 s at 10 GiB (`REAL_STATE.md:236`) |
| Engine API (stage/root/commit) | `store/v2.tl`, table in `DISK_NODE.md:706-733` | main | `v2_put_*` staging caps 262,144 accounts / 4,194,304 slots per batch |
| Radix staging sort | `store/v2.tl:2331-2345` (stable LSD, 8x8-bit passes on a 64-bit prefix) | main (5fcbcccf per handoff) | |
| Hashed-key staging | `v2_put_account_h` `v2.tl:2072`, `v2_put_slot_hh` `:2137` | main (a6197a6a) | root_us -27% (`REAL_STATE.md:3241-3277`) |
| Root workers, batched rehash, root-ahead, bucket groups | `store/v2_root.tl` (`v2r_roots` `:3082`, `v2r_start` `:1590`, `v2r_ah_go` `:2775`, groups `:2205-2330`) | main | R=8 default |
| WAL (logical record, mirrored halves, mend, syncer) | `store/v2_wal.tl` (`v2_finalize` `:468`, `v2w_open` `:951` recovery), `v2_wal_file.tl` (syncer), `v2_wal_sim.tl` | main (M2 9066a0d5, syncer) | ~40 B per write; records 512 B aligned (`DISK_NODE.md:773-800`) |
| Delta layers in shared memory, union lookup, reader views | `store/v2_delta.tl` (`v2_pub_pending` `:618`), `DISK_NODE.md:959-1024` | main (109811c7, d5a93381 galloping union) | 16 GiB NORESERVE shared arena, ids never reused, seqlocked control page |
| Merger, reader epochs/pins | `store/v2_merge.tl` (`v2m_fork` `:479`, `v2m_adopt` `:945`, `v2e_reserve` `:308`, `v2e_take` `:326`, `v2e_hold` `:342`, `v2e_advance` `:383`) | main | |
| Kept layers / one root per block | `node/state_disk2_kept.tl`, `v2_keep_root` `v2_wal.tl:1158`, `v2_finalize_kept` `:1841` | main | ≥40 of 48 pipelined blocks finalize from kept root in tests |
| Export/import of a rooted batch (for an off-process sealer) | `v2_seg_export(block, h)` `store/v2_wal.tl:1299`, `v2_keep_import(block, h)` `:1424`, shared double buffer `v2_seg_buf` `:1288` | main (sealer itself parked on `wip/seal-ahead` 4b65cbb9/d5da5857) | import ~9 ms for ~1.7 MB/block (`REAL_STATE.md:3757-3760`) |
| Resident expiring-nonce ring + seen set | `node/state_disk2_hot.tl` on `wip/v2core-nring-land` 042d3272 (+749 lines, +191 in v2.tl `v2q_*`) | **not on main** | 417 MB shared mapping; builder forks at open; -15 us/tx exec in bench mode B (`REAL_STATE.md:3650-3700`); unlanded seen[new-hash] on `wip/nring-seen` 7f27b900 |
| Parallel import (forked workers, partitions) | `store/v2_import.tl` | main | bloat10gf import 82-101 s vs Rust 485-674 s (`REAL_STATE.md:63, 236`) |
| Record-cache budget/eviction | `node/state_disk2_ev.tl` | main (98f29132) | |
| Forked v2 readers | `node/state_disk2_rd.tl` (`sd2r_start` `:47`, `sd2r_account/slot/code` `:85-113`) | main | exit 98 after 8 stale reads |
| Keccak batch / JIT | `crypto/keccak.tl:267 keccak256_many`, `crypto/keccak_jit.tl`, `store/mpt.tl:40 st_keccak256` | main | |
| Parallel executor records (TL_PAR) | `node/handler_par.tl`, `handler_par_tail.tl`, contract `node/iface.tl:61-84` (`exec_par_run/commit/...`) | main | correct on forked readers (`wip/disk2-par` 0d139e84) but contends for CPUs while root-ahead is on-thread |

---

## 7. Commands and how long they take

Timed by me on this Hand in `~/wt/intmap` at 4f98d36 (logs in `~/engine/intmap_logs/`):

| Step | Command | Hand wall time | Result |
|---|---|---|---|
| Bootstrap (seed rebuilds itself, byte-identical) | `sh scripts/bootstrap.sh` | **16 s** | ok, seed 2,216,142 bytes, sha256 e53fb556... |
| Scorecard ratchet (also builds validator, follower, disk and disk2 seams) | `sh scripts/scorecard.sh --check` | **158 s** | ok (note: hand_written_lines 45,634 -> 45,632 available) |
| Checked-lines meter (builds gen0, regenerates gen0 modules) | `sh scripts/meter.sh --check` | **142 s** | ok: checked 47.9% >= 47.0% |
| disk/disk2 vs full differential | `GROUP=disk bash scripts/test.sh` (= `tests/node/state_disk/run.sh 2 200` + `tests/node/state_disk2/run.sh 2 300`) | **59 s** | 12 + 21 passed |
| disk2 validator build | `STATE_FILES=disk2 sh scripts/node-devnet/build-validator.sh seed/tlc OUT` | **270 s** (10,720,261-byte ELF) | ok |
| full validator build | `STATE_FILES=full sh scripts/node-devnet/build-validator.sh seed/tlc OUT` | **197 s** (9,511,605-byte ELF) | ok |
| store group (v2_dst, v2_root, v2_kill, v2_import, state/trie/kv DSTs) | `GROUP=store bash scripts/test.sh` | **559 s** | 2 passed (store + syms) |
| in-memory state group | `GROUP=state_full bash scripts/test.sh` | **144 s** | passed |

Other commands (not timed here):

- Pre-push gates (README.md:86-88: "Whoever opens a pull request runs `bash scripts/test.sh` and `sh scripts/scorecard.sh --check` on the branch rebased onto main ... Nothing gates a merge"): `git fetch origin && git rebase origin/main`; `sh scripts/bootstrap.sh` (after src-tl changes to the compiler: `--update` and commit seed/); `sh scripts/scorecard.sh --check`; `sh scripts/meter.sh --check`; `GROUP=disk,store bash scripts/test.sh` for a store change; add `GROUP=node SHARD=i/3` (3 jobs ~6 min each per `scripts/test.sh:578-580`), `GROUP=val_full` (val_full, par, build_bench, synth), `GROUP=state_full` when shared files (propose/import/voter/state.tl/state_full.tl) change. `bash scripts/test.sh` alone runs everything but tlnet/bloat/rpconly.
- Datadir tool: `V2=1 sh scripts/harness/build-datadir.sh OUT` (`scripts/harness/build-datadir.sh:1-28`).
- Offline in-memory builder bench, runnable on a Hand without datasets: `scripts/node-build/bench.sh` (pre-signed TIP-20 transfers, every root checked by a follower import; `docs/ARCHITECTURE.md:117`), build `scripts/node-build/build.sh <tlc> <out>` (honours STATE_FILES).
- io_uring microbench: `scripts/storage/uring_bench.sh FILE` (needs a cgroup v2 delegation and drop_caches).
- **Build bench locally is not possible on this Hand as-is**: `scripts/storage/buildbench.sh tempolang@<label> bloat10gf` needs `$SD/bin` (Rust tempo 1.19.0, `tempo-xtask` built with cargo, txgen `TXGEN_TEMPO_BIN` from tempo's contrib/bench), the bloat10gf dataset (`SIZE_MIB=10240 BLOAT_BALANCE=16777215 sh scripts/storage/setup.sh bloat10gf`: an 11 GB dump), an import (`sh scripts/storage/run.sh bloat10gf "import disk" tempolang@bb`), a cgroup root for MEM_CAP (`SB_CG_ROOT`) and CPUS 0-15; none of /data, ~/rsb or these binaries exist here, and this Hand has 5 vCPUs. Recipe from `docs/REAL_STATE.md:3330-3336`:
  ```
  export SD=~/rsb/sd TL_FRONT_BB=<disk2 bundle> CPUS=0-7 MEM_CAP=24G COLD=1 SB_CG_ROOT=... \
    TXGEN_TEMPO_BIN=<txgen>/release/txgen-tempo TXGEN_CPUS=8-15
  sh scripts/storage/setup.sh bin
  SIZE_MIB=10240 BLOAT_BALANCE=16777215 sh scripts/storage/setup.sh bloat10gf
  sh scripts/storage/run.sh bloat10gf "import disk" tempolang@bb     # once
  ROUNDS=3 NONCE=expiring sh scripts/storage/buildbench.sh tempolang@bb bloat10gf   # mode B; FEED=rpc for C
  ```
  It runs with `TL_SPEC=0` by default (no speculative child, `buildbench.sh:66-70`) and reports per-block P-line fields b/s/x, merge, root, seal (printed by `val_glue.tl:3716-3762` from `pr_ms`, `pr_ms_sel`, `pr_ms_exec`, `pr_stg[PR_G_*]`).

---

## 8. How a bench-box run packs a bundle, and what a new mode needs to be benchable

### 8.1 Packing today

`STATE_FILES=disk2 sh scripts/harness/pack.sh OUT [ELF]` (`scripts/harness/pack.sh:1-75`):
1. builds the validator ELF via `scripts/node-devnet/build-validator.sh seed/tlc` (which reads STATE_FILES; `:16` accepts only disk/disk2, else full) unless an ELF is given; it concatenates rt/sys/hex, crypto, codec, `node/iface.tl`, `$HOOKS` (state_api + pc + state files + exec + handlers + dkg), `$TRIE`, import/mempool/voter/propose, the sx_validator list, fin/follow/snap/vpx/spv, RPC files, devp2p, `val_glue.tl`, blanking comment lines to stay under tlc's MAX_SRC, then `tlc build0`;
2. copies it to `bin/sx_validator_full` (`pack.sh:24`);
3. for disk2 builds the datadir tool with `V2=1` (store/v2_eng.tl's eng_* API over v2, parallel import) and writes `bin/DATADIR_V2` = 3 (`pack.sh:25-32`);
4. adds `tempo` (the tempo-compatible front) and `tl-datadir`, genesis.sh/forks.sh, a VERSION, and appends a tar.gz to a bash stub (`pack.sh:33-75`).
At run time `scripts/harness/tempo` maps reth/consensus flags to the node input lines, defaults `TL_SPLITVAL=1` when `bin/DATADIR_V2` exists (`tempo:293-298`), and `tl-datadir` chooses `state.v2` and Store Format 3 (`tl-datadir:79-86`, `:263-272` refuses a datadir of another format). The node opens the store from the node input's `F <path>` line: `prestate_load_file` `state_full.tl:1969-1988` -> `sb_store_load`.

The storage harness selects the bundle by label: `tempolang@<label>` uses `TL_FRONT_<LABEL>` (upper-cased, '-' -> '_') for `run.sh` axes import/disk/startup/load/cold (`scripts/storage/run.sh:12-15, 32-36`) and `buildbench.sh` (`:57-60`); datadirs are per label (`impl.sh impl_datadir`). Box A/B of the shared build path uses `scripts/bench-box/ab.sh` (MODES landed/lone/replay; in-memory validators), e.g. 17.5k -> 18.4k landed tx/s rows in `docs/PERF.md:284`.

### 8.2 What a new mode (call it disk3) needs

1. `node/sources.sh`: an `SF_DISK=3` branch with its own file list (only linked in disk3), keeping the mpt.tl-first ordering if it uses `mpt_sl` (`sources.sh:166-178`).
2. The backend symbols of section 1.2 (either the layer-4 hooks `st_back/st_persist_*/sb_store_*` under state.tl+state_full.tl, or its own `bk_state_*` + `state_root` + `ovl_*` + `state_checkpoint/revert` + mirrors if it wants TL_PAR/TL_SPLITVAL).
3. `scripts/node-devnet/build-validator.sh:16` and `tests/node/state_disk/build.sh`: accept `disk3`.
4. `scripts/harness/pack.sh`: a datadir tool for its format (an import path from a TEMPOSB dump: `tl-datadir init-from-binary-dump` calls `datadir_tool import`) and a marker file (like `bin/DATADIR_V2`); `scripts/harness/tl-datadir`: its Store Format number and file name; `scripts/harness/tempo`: any default knobs (TL_SPLITVAL).
5. Then unchanged: `TL_FRONT_DISK3=<bundle> sh scripts/storage/run.sh bloat10gf "import disk" tempolang@disk3`, `DURATION=90 TPS=50000 sh scripts/storage/run.sh bloat10gf load tempolang@disk3` (N=3 rotated with reth), `buildbench.sh tempolang@disk3 bloat10gf`; 100 GiB via `scripts/storage/stage100.sh`. Report rows in docs/REAL_STATE.md as bench-box N=3 (Lessons).
6. Scorecard: add the seam to `scripts/scorecard.sh:108-156` so it must build.

### 8.3 Paths that must not regress, and their guards

| Path | Built by | Guard |
|---|---|---|
| In-memory validator (STATE_FILES=full), the devnet/mixnet/AWS bench node | `scripts/node-devnet/build-validator.sh` | `GROUP=val_full` (val_full: 200 pinned devnet blocks, propose_match; par; build_bench: 1,800 transfers built and re-imported with every root checked; synth), `GROUP=state_full`, `GROUP=node` (`tests/node/run.sh` vs `expected.txt`, difffuzz, par, replaybox, snap, val_rpc, mempool), mixnet, ab.sh landed |
| Full-state follower / replay (`STATE_FILES=full scripts/node-follow/build.sh`) | node-follow | `tests/node/replaybox`, `tests/node/synth` (200-block payments chain from a block-0 snapshot, every root), `scripts/node-replay/run.sh` (mainnet from genesis, off-CI), `scripts/storage/replay.sh` |
| Stateless witness follower (default ST) | node-follow | `GROUP=node` vectors |
| disk / disk2 | sources.sh | `GROUP=disk`, `GROUP=store` (v2_dst/v2_root/v2_kill/v2_import), scorecard seam builds |
| Binary identity | | new-mode files must not change the full validator/follower sha256 (`DISK_NODE.md:661-663`); scorecard measures only those two builds |

Shared files a new pipeline is likely to touch (propose.tl, import.tl, voter.tl, val_glue.tl, state_full.tl, store/state.tl) are linked by the in-memory node, so changes there need the val_full/node/state_full groups plus a box A/B (`DISK_NODE.md:604-607`). Most are still `@legacy;` (import.tl, state_disk2.tl, store/state.tl; Appendix B C5), and calling them from a checked file needs `@trusted` forwarders, capped at 90 (`docs/scorecard.txt` `max forwarders 90`).

---

## Appendix A: state roots and correctness harnesses (helper agent 5, ~/engine/intmap_part_roots.md)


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


## Appendix B: tl0 concurrency, codegen, units/sealed/session (helper agent 6, ~/engine/intmap_part_lang.md)


Repo tempoxyz/tempolang, worktree ~/wt/lang6 at origin/main = 4f98d3668e0d2b744e0738eec17cfe913216e2e2.
Refs are repo-relative path:line at that commit. Guesses are marked (est.). Read-only: nothing built or pushed.

---

## (A) Concurrency primitives tl0 offers today

### A0. Headline facts

* **No threads.** docs/DISK_NODE.md:439: "tl0 has no threads, so every stage off the validator thread is a forked process that talks over MAP_SHARED SPSC rings with futex wake (the rfr_* and spv_* pattern)". Also docs/STORAGE.md:211.
* **No CLONE_VM anywhere.** The only clone calls: syscall6(56, 32785, ...) = CLONE_PARENT|SIGCHLD (src-tl/node/import.tl:4377; src-tl/exec/par_ahead.tl:2859-2860 pax_clonep), and syscall6(56, 1024|17, ...) = CLONE_FILES|SIGCHLD, shared fd table but copied memory (src-tl/node/rpc_workers.tl:543). Everything else is plain fork (57) via nd_fork (src-tl/node/hex.tl:123) or raw syscall6(57,...). clone3 (435) appears only in the compiler's fork detector (src-tl/tl0c/units.tl:63).
* **No atomic instructions, no fences.** The full intrinsic list is: exit read write wadd wsub wmul sar slt neg arena_alloc mmap load64 load8 store64 store8 argc argv mprotect call2 syscall6 bufaddr arena_reserve mulhi adc sbb carry rotl rotr not bswap prefetch (src-tl/tl0c/lex.tl:131; codegen kinds src-tl/tl0c/gen.tl:3152-3175). load64/store64 are plain mov. grep for lock/xadd/cmpxchg/mfence/sfence/lfence in src-tl encoders (x86.tl, crypto/x86_jit.tl, ctx86.tl, gen.tl) finds nothing; the only "xadd" is the function name eng_xadd (src-tl/store/eng.tl:2486). Stated in docs and code:
  * docs/DISK_NODE.md:550-558: "tl0 has no fence, and x86 TSO lets a reader's page load pass its own pin store, so pins make reuse under a reader rare but cannot exclude it. Correctness comes from detection (page checksum/gen) ... Stores stay in order and loads stay in order under TSO, so neither needs a fence."
  * src-tl/store/v2_root.tl:27: "tl0 has no compare-and-swap for work stealing" (hence static partition).
  * src-tl/store/uring.tl:18-19, src-tl/store/v2_merge.tl:225-226: "plain stores ... no atomics are needed"; "Each slot word has one writer at a time ... x86 TSO".
  * Consequence: every cross-process protocol is single-writer-per-word (SPSC rings, per-worker cache-line words, generation/seqlock words, done words). x86-only. The one TSO hazard (store then load of a different address) is handled by detection and retry, not fences. There is no fetch-add, CAS, MPMC queue or StoreLoad ordering today.
* **Escape hatch for a real atomic (est., not in tree):** the JIT pattern (mmap page, emit bytes with store8, mprotect RX, call2(f, a, b)) could emit a lock xadd / lock cmpxchg stub. Nothing in the tree does; it would be an out-of-line call (tl0c has no inline asm) and counts as a raw call2 site for the checker (src-tl/tl0c/safety.tl:86-90).

### A1. Memory model and allocation

* **Arena:** arena_alloc(n) returns zeroed 8-aligned memory from one bump arena mmap'd lazily on first use. T0_ARENA_SIZE = 17179869184 (16 GiB), src-tl/tl0c/gen.tl:29. Runtime stubs in gen_runtime, gen.tl:4262-4340: l_mmap (4265) = mmap(NULL,len,PROT_RW,MAP_PRIVATE|MAP_ANONYMOUS 0x22) + madvise(MADV_HUGEPAGE); l_arena (4295) takes the size from [rt_vars+24] (set once by arena_reserve before the first alloc, gen.tl:3320-3334) else 16 GiB. Never freed; halts (ud2) when full. Wrappers: rt_alloc/rt_mmap src-tl/rt.tl:181-192; nd_alloc/nd_mmap (@trusted, @span(return,n)) src-tl/node/hex.tl:94-102; mpt_block(n, m) (arena if m==0 else mmap) src-tl/store/mpt.tl:156. The checker knows an arena pointer is < 2^47 (safety.tl:37, :110).
* **Across fork:** the arena is MAP_PRIVATE, so a child gets a COW image and later heap writes are private. Anything shared must be mapped MAP_SHARED before the fork (src-tl/node/rpc_workers.tl:17-19; src-tl/store/v2_delta.tl:26-30). COW fork copies page tables, which is why workers are persistent and forked through a CLONE_PARENT tree (src-tl/node/fpx.tl:6-12; src-tl/exec/par_ahead.tl:1215-1226).
* **Shared memory creation:**
  1. mmap(NULL,n,RW,MAP_SHARED|MAP_ANONYMOUS|MAP_NORESERVE = 16417,-1,0): nd_shm (src-tl/node/hex.tl:116, returns 0 on failure), nd_mmap_shared (hex.tl:104, halts), v2l_shm (src-tl/store/v2_delta.tl:122), v2wd_shm (src-tl/store/v2_wal_file.tl:367, halts 78).
  2. memfd: syscall6(319) + ftruncate(77) + mmap(MAP_SHARED|MAP_FIXED = 0x11) laid over the middle of the arena (node pool sharing: src-tl/store/state.tl:1890-1940, 2262-2290); follower Y-worker ring src-tl/drivers/node_follow.tl:1686-1700 (memfd so re-exec'd workers can map it).
  3. io_uring rings: mmap(MAP_SHARED, ring_fd) (src-tl/store/uring.tl:130-146).
  4. No shm_open / SysV shm. Shared mappings are never unmapped.

### A2. Raw syscalls (the only OS interface is syscall6(nr, a1..a6))

Wrappers with numbers: src-tl/sys.tl:7-17 (READ 0, WRITE 1, OPEN 2, CLOSE 3, DUP2 33, FORK 57, EXECVE 59, EXIT 60, WAIT4 61, PIPE2 293); store/filedisk.tl:30-36 (PREAD 17, PWRITE 18, FSYNC 74, FDATASYNC 75, FTRUNCATE 77); uring.tl:45-46 (425 setup, 426 enter). Numbers actually used tree-wide (grep syscall6(N; x86-64 names): 0 read, 1 write, 2 open, 3 close, 4/5 stat/fstat, 7 poll, 8 lseek, 9 mmap, 11 munmap, 12 brk, 13/14 sigaction/procmask, 16 ioctl, 17 pread64, 18 pwrite64, 20-22 writev/access/pipe, 24 sched_yield, 25 mremap, 28 madvise (HUGEPAGE, REMOVE), 33 dup2, 35 nanosleep, 37 alarm, 39 getpid, 41-55 socket family (53 socketpair, 54 setsockopt), 56 clone, 57 fork, 59 execve, 60 exit, 61 wait4, 62 kill, 72 fcntl, 73 flock, 74 fsync, 75 fdatasync, 77 ftruncate, 80-84 chdir/rename/mkdir/rmdir, 87 unlink, 91 fchmod, 95 umask, 98 getrusage, 109 setpgid, 110 getppid, 112 setsid, 121 getpgid, 157 prctl, 160 setrlimit, 202 futex, 203/204 sched_set/getaffinity, 217 getdents64, 221 fadvise64, 228 clock_gettime, 231 exit_group, 232 epoll_wait, 233 epoll_ctl, 247 waitid, 285 fallocate, 288 accept4, 289 signalfd4(?), 291 epoll_create1, 293 pipe2, 318 getrandom, 319 memfd_create, 425 io_uring_setup, 426 io_uring_enter. (A few names beyond the ones I read at the call site are inferred from the number: est.) Not used: eventfd (284/290), io_uring_register (427), futex_waitv, clone3, mlock, membarrier, rseq. Compiler rules: syscall6 with a non-literal number is an unproven site (safety.tl:9-12); memory-unmapping syscalls are tracked (src-tl/tl0c/region.tl:1707). Each wrapper is an @trusted("...") leaf needing a row in the trusted table (see C5).

### A3. How today's forked workers communicate

* **futex idiom** (syscall6(202, addr, op, val, timespec,...), shared (non-PRIVATE) variant): worker stores a word with plain store64 and FUTEX_WAKEs only if the sleeper announced itself; sleeper does a few sched_yield looks (PX_BAR_SPIN / PX_NAP_SPIN = 8, import.tl:1727-1731) then FUTEX_WAIT on the word with the expected value (kernel re-checks under its lock: store-before-wait returns EAGAIN, no lost wake; a missed wake costs one timeout). Instances: imp_px_pub (src-tl/node/import.tl:4046), imp_px_nap (4058; wake word at imp_px_slots()+16*PX_MAXW; 500 us timeout), imp_px_bar barrier (4077), fpx_wake/fpx_worker (src-tl/node/fpx.tl:111-114, 433, 452), rfr_nap/rfr_wake (src-tl/node/rpc_workers.tl:618, 630; 5 ms timeout).
* **imp_px_* (TL_PAR per-block workers)** (import.tl:1700-1790): one MAP_SHARED mapping imp_px_mem = PX_HDR(72) * IMP_MAX_TX tx headers, then PX_WREG (256 MiB) * workers record regions, then a control area imp_px_slots() (4312: pids at 8w, done words at +PX_DONE_OFF(512)+8w, nap word at 16*PX_MAXW). Worker w takes txs w, w+n, ...; writes its record in its region; publishes header state (0 pending, 1 record, 2 run-here, 3 sender failed) with imp_px_pub. Committer consumes headers in order (spin/yield, futex nap), replays or re-executes. Fork tree: worker 0 forks the rest with CLONE_PARENT (imp_px_spawn 4368). Pids parked in imp_px_pid[PX_MAXK=64] under session PxWorker (1747). Death: prctl(PR_SET_PDEATHSIG,SIGKILL) + getppid check (imp_pdeath 4356).
* **vpx/fpx persistent workers** (src-tl/node/vpx.tl:1-60; src-tl/node/fpx.tl:1-60): write-set ring in nd_shm(536870912) + 4 KiB control page (offset 0 = logged length written by the committer; 64+8w = worker w's replayed length); workers mirror committed state; blocks handed as ring entry type 4 (generation, raw length, hints, raw block, hints 21 B/tx); done words in import.tl's mapping. Idle workers FUTEX_WAIT on the ring length; re-fork when the mirror missed an op, ring full, worker dead, or *_WAIT_MS = 400 exceeded.
* **par_ahead / TL_PARX** (src-tl/exec/par_ahead.tl:1-125): shared pax_tab: control page (phase-1 word per worker @0, ack @512 PAX_ACK, window gen @1024 PAX_GEN, counts @1032...), PX_HDR tx headers, per-worker record regions; staging buffers and logs double-buffered by window parity; barrier pax_bar (:2272); workers pinned by sched_setaffinity (pax_place :411); idle workers yield then nanosleep(50 us), the committer spins.
* **v2 merger** (src-tl/store/v2_merge.tl:1-60, 195-260): fork() of a COW child that merges every layer it holds at fork time into pages, fsyncs, flips the superblock, exits; parent adopts when wait4 returns status 0 (v2m_adopt). Pid parked in v2m_job (session V2MJob :228).
* **forked readers / reader pins** (v2_merge.tl:262-420): shared epoch table v2e_tab = v2wd_shm(4096) (V2E_SLOTS=64, slot i at 64+16i: epoch(gen+1) | state). Handshake: node v2e_reserve() (:308) before fork; child v2e_take(slot)/v2e_hold (:326/:342) writes its pid, v2e_advance (:383) moves its view under the delta seqlock; v2e_unpin (:355) on done; node v2e_release (:364) after reaping. Pages freed by superblock g are reused only when every slot is 0 or newer; a stale read is caught by page checksum and retried (DISK_NODE.md:550). Reader: src-tl/node/state_disk2_rd.tl:1-60 (sd2r_start :40, exit 98 on no slot or SD2R_TRIES=8 stale reads).
* **shared delta layers** (src-tl/store/v2_delta.tl:1-50): arena (V2L_ARB = 16 GiB NORESERVE), table and control page are MAP_SHARED, mapped before any fork and written only by the mapping process (v2l_pid). Layer ids never reused; control page seqlock: 0 seq (odd = changing) | 8 gen | 16 n | 24 fin | 32 pending id+1 | 48 oldest live id | 1024+16i reader pins | 8192+8l layer ids. Ring bytes reclaimed with madvise(MADV_REMOVE) only below the oldest pinned id, one reclaim late because "a reader's pin may still sit in its store buffer" (docs/DISK_NODE.md:975; v2l_publish :256, v2l_reclaim :293, v2l_view_seq :395, v2l_pin_set :215).
* **root workers** (src-tl/store/v2_root.tl:1-60): R processes forked once; static partition by first key byte ((b*R)>>8); jobs/leaves/results in MAP_SHARED regions mapped before the fork (V2R_JB 570 MB, V2R_LB 855 MB, V2R_OB 1.4 GB); per-worker SOCK_SEQPACKET socketpair carries a 32-byte message (v2r_pair :223, v2r_wmsg :240, MSG_NOSIGNAL); parent blocks on replies; a dead worker = EPIPE/EOF and the parent does its share. Round typed by session V2rRound (:1665).
* **WAL syncer** (src-tl/store/v2_wal_file.tl:137-260): forked at first send; two pipe2 pipes: 8-byte request word (0 = exit) -> fdatasync -> 1 status byte back (v2wd_sync_send :244, v2wd_sync_wait :259, PDEATHSIG :354). Blk session has Logged -> WalSync -> WalApplied -> Applied (v2_wal.tl:52-66).
* **rpc workers** (src-tl/node/rpc_workers.tl:1-50, 540-560): clone(CLONE_FILES|SIGCHLD); shared epoll (EPOLLONESHOT); SCM_RIGHTS hand-off over socketpairs; front-worker rings MAP_SHARED (2 cache lines posted/done per worker, RFR_N=1024 entries of RFR_ES=12288 B, rfr_ent :599).
* **io_uring** (src-tl/store/uring.tl): io_uring_setup -> fd; one mmap for SQ+CQ (FEAT_SINGLE_MMAP) and one for SQEs at IORING_OFF_SQES=0x10000000; flags SINGLE_ISSUER|DEFER_TASKRUN|SUBMIT_ALL|NO_SQARRAY; only IORING_OP_READ (22), 4 KiB pages, QD 64, 256 SQ / 512 CQ; one ring per process, re-created after fork (SINGLE_ISSUER); pread fallback. API ur_get_batch(fd, offs, bufs, n) (:728) is submit-and-wait. No registered buffers/files, no write/fsync ops, no SQPOLL.

### A4. Table: primitive | where | used by | limitations

| primitive | where | used by | limitations |
|---|---|---|---|
| fork (57), nd_fork | hex.tl:123, sys.tl:13 | vpx, fpx, root workers, merger, readers, syncer, spv | COW page-table copy; heap diverges; no shared pointers |
| clone(CLONE_PARENT|SIGCHLD) | import.tl:4377, par_ahead.tl:2859 | TL_PAR / TL_PARX fork trees | still a process |
| clone(CLONE_FILES|SIGCHLD) | rpc_workers.tl:543 | rpc read workers | memory copied; no CLONE_VM / threads |
| MAP_SHARED|ANON|NORESERVE (nd_shm) | hex.tl:104-122 | all rings and tables | map before fork; never freed |
| memfd + MAP_FIXED over arena | state.tl:2262-2290, node_follow.tl:1686 | node pool sharing, Y workers | fixed-address overlay; pool must fit |
| plain load64/store64 + x86 TSO | everywhere | seqlock, done words, SPSC rings | single writer per word; no RMW; no StoreLoad ordering; x86 only |
| seqlock (odd/even gen) | v2_delta.tl control page, v2_merge.tl:383 | reader view of layers | one writer process; readers retry (V2E_TRIES=256) |
| epoch pin table | v2_merge.tl:262-420 | page-reuse safety | not exclusion: checksum detection + retry |
| futex WAIT/WAKE (202, shared) | import.tl:4046-4077, fpx.tl:111, rpc_workers.tl:618 | sleeping committer and workers | 32-bit compare; missed wake = timeout (500 us / 5 ms) |
| sched_yield / nanosleep | hex.tl:124, fpx.tl:82 | spin back-off | burns a core / us-scale latency |
| socketpair SEQPACKET | v2_root.tl:223-240 | root round dispatch | a syscall per message |
| pipe2 req/answer | v2_wal_file.tl:200-260 | WAL syncer | blocking 8-byte word |
| epoll + SCM_RIGHTS | rpc_workers.tl | rpc | n/a |
| io_uring read batch | uring.tl | page prefetch | reads only; per-process ring; sync batch API |
| prctl PDEATHSIG + getppid | import.tl:4356, v2_wal_file.tl:354 | worker lifetime | re-arm in every child (unit PdArmed until fork, import.tl:4354) |
| sched_setaffinity | par_ahead.tl:2804, import.tl:6444 | worker pinning | |
| JIT page (mmap, RX, call2) | crypto/x86_jit.tl, exec/pc_jit.tl | crypto kernels | only route to lock ops (est.); out-of-line, 2 args |
| prefetch(a) intrinsic | gen.tl:3312-3318 | tries/pages | hint only |

---

## (B) Comptime / specialization / code generation

* **src-tl/gen0.tl (7,569 lines) is not a general comptime facility.** It is the tl-ledger -> tl0 source emitter ("the tl-ledger tl0 backend", gen0.tl:1-50). drivers/gen0.tl parses and checks a tl-ledger program (examples/precompiles/*.tl, e.g. TIP-20, nonce, fee manager; same parse.tl/check.tl/flow.tl as tlc check) and, only if every proof obligation holds, prints a tl0 module with prefix P_ (const P_E_<error>, P_S_<state>, P_O_<op>; fn P_<op>(a) over 32-byte words; P_call(op,a); the embedder supplies P_get/P_put). Invoked as gen0 FILE PREFIX (docs/ARCHITECTURE.md:392-396), built from rt sys u256 num lex parse prover check flow x86 gen gen0 drivers/gen0 (scripts/meter.sh:41-44). Output is committed, e.g. src-tl/node/pc_lg_nonce.tl line 1 "Generated by gen0 from examples/precompiles/nonce.tl: do not edit". meter.sh and scorecard.sh regenerate each module and count it as proven only if byte-identical. Tests: tests/gen0/*.tl + tests/gen0/run.sh (scripts/test.sh:557-561), tests/oracle/run.sh. It does not help specialise storage code unless the logic is a tl-ledger program (word/u256 cells, require/assign, no loops over memory): a poor fit for a page/record engine.
* **tl0 has no generics, macros, templates or comptime** (src-tl/lib/cap.tl:1-12: "tl0 has u8/u64 scalars, fixed-size global arrays and structs, and no generics"). Specialisation is done by: (1) constants; (2) per-build file choice, since a program is a concatenation of files with no imports and priv for file-private names (docs/ARCHITECTURE.md:968-973), with stub files swapped in (snap_stub.tl, rpc_sink_none.tl, trie_async_stub.tl); (3) env-var runtime switches (TL_PAR, TL_VPX, ...); (4) runtime machine-code generation.
* **Build-time constants:** const NAME = <cexpr>; with + - * / % << >> & | ^ and parentheses over numbers and earlier consts, folded at parse time; overflow, divide by zero, shift > 63 are error 47, non-constant forms 46 (src-tl/tl0c/parse.tl:236-297; use e.g. src-tl/check.tl:50, crypto/bls12381_fp.tl:22). Many files still write folded literals with the product in a comment (v2_root.tl:60-75).
* **Inlining rule** (src-tl/tl0c/gen.tl:2754-2775 header, il_can 2924-2934; docs/ARCHITECTURE.md:984-995): a function is inlinable when its expanded body (calls it inlined included) is at most IL_MAX = 256 tokens and has no typed let (let c: u64 = ...). At a call site it is inlined only if (a) its expanded cost <= IL_SMALL = 128, or the caller has a loop (n_loops != 0; ARCHITECTURE: "256 at a call inside a loop"), and (b) it is defined earlier in source order than the caller (il_fi[n] <= il_cur), so "already compiled on its own" and no recursion, and (c) argument slots fit IL_STK = 4096. Args evaluated once in order into fresh slots (a lone unassigned local param is aliased); the depth guard stays. Tests: tests/tl0/inline*.tl. lib/mem.tl:16-22 keeps mem_bad out of line with a typed let to save inline budget. Implication: define tiny accessors before their callers (file order matters) and keep them under 128 tokens; a typed let silently blocks inlining.
* **Register allocation:** nine hottest locals per function in rbx r12-r15 r8-r11, weighted by loop depth (ARCHITECTURE.md:980-983).
* **JIT / runtime code generation:** pattern = mmap page, append bytes with store8 via xj_asm_* encoder forms, mprotect to read+exec, call with call2(f, a, b) (two args only, src-tl/rt.tl:190). Facilities: src-tl/crypto/x86_jit.tl (1,832 lines; shared encoder plus xj_blake2b_build, xj_sha256_build / SHA-NI, xj_keccak_build, AVX-512 xjk_build / xjk8_build; header :1-50), crypto/keccak_jit.tl (keccak_use_jit()), exec/pc_jit.tl (pc_jit_init), crypto/secp256k1_jit.tl, bn254_jit.tl, bls12381_jit.tl, chacha_jit.tl, hash_jit.tl, node/pc_p384_jit.tl (P-384 mul/add on BMI2/ADX, cpuid-gated, :1-30), store/mpt_mem.tl mm_pf (assembled prefetch stub, ARCHITECTURE.md:3016). src-tl/crypto/jit_map.tl is only a perf-map writer (/tmp/perf-<pid>.map, on with TL_PERFMAP=1, jit_map.tl:1-14). Encoders are checked byte-for-byte against GNU as (tests/crypto/x86/run.sh). JIT is the only way to emit CPU-feature code (AVX-512, SHA-NI, mulx) and, in principle, instructions tl0 lacks (est.: lock cmpxchg, pause, mfence, rdtsc).
* **Attributes** tl0c recognises (word list src-tl/tl0c/safety.tl:139: init run bound total must consensus rec range pre trusted legacy effect grant capacity roots report span once slots after; semantics safety.tl:1-65):

| attribute | meaning |
|---|---|
| @init / @run | init-phase entry (alloc allowed) / run-phase entry: nothing reachable may arena_alloc, arena_reserve, mmap or non-literal syscall (61) |
| @bound(N) | worst-case steps incl. callees <= N (62); not recursive (63) |
| @total | all trap sites proven unreachable (65); calls only @total/checked/@trusted (66); not recursive (67) |
| @consensus | @run + @total |
| @must | result must be handled (64) |
| @rec(N) | recursion bounded by first-param depth (68, 69) |
| @pre(p op t && ...) | precondition: assumed in body, proven at each call (72 in a @total caller) |
| @trusted("reason") | audited, sites counted not required; module-wide form @trusted("r"); (checked.tl:15); needs a trusted-table row |
| @legacy; | module marker: file unchecked, counted legacy (checked.tl:12); @legacy before an item is 60 |
| @span(p, n, return, k ...) | parameter p maps >= n bytes; @span(return, n): result maps n bytes (region.tl:443, 889) |
| @range(N) (before var) | elements <= N, every store proven (71); @range(140737488355328) holds an arena pointer |
| @capacity(N, full|fatal|drop|evict) (before counter var) | fill counter bound + overflow policy (73, 74, 76; capck.tl:1-30) |
| @once | first-use initialiser guarded on a global (73 if wrong shape; v2_merge.tl:277) |
| @effect(name) / @grant(name) | effect capability: callers carry @effect or @grant (90; effects.tl:1-30; e.g. wmbox, vpx.tl:104-110) |
| @after(A) | every call follows a call to A (132, 134; after.tl) |
| @roots / @roots(report) | dispatcher: every direct callee needs @bound (78) |
| @slots(A, N[, P]) / @slots(A, p, ...) | slot-region ownership in a shared array (96-100; own.tl:1-30) |
| (no @pure) | purity is inferred; dropped pure results are error 95 (pure.tl:1-30) |

Loop fuel: every while carries fuel N (trap on exhaustion); wadd/wsub/wmul/slt/sar are wrapping or signed; plain + - * trap on overflow. @trusted accessors (lib/mem.tl, mpt_sl) combine @span + @pre so @total callers must prove the index.

---

## (C) Units, sealed types, session types

### C1. Units and sealed types (src-tl/tl0c/units.tl, docs/ARCHITECTURE.md:1170-1270)

Declarations (top-level items):

    unit Gas;                    // quantity (src-tl/exec/abi.tl:58-68: Gas Nonce BlockNum Timestamp Millis AmountW PriceW Addr20)
    unit Wei = Gas * GasPrice;   // product unit
    unit AuthRole = f;           // value only f makes, never invalid (no 116)
    unit PdArmed = imp_pdeath until fork;   // src-tl/node/import.tl:4354: stale after a fork
    sealed TxValid = tx_run;     // src-tl/exec/tx.tl:476: only tx_run mints one
    sealed CertOk;               // src-tl/consensus/verify.tl:683: only its own file mints
    sealed Tip20Addr = np_is_tip20(a20);   // src-tl/node/pc.tl:161: predicate-sealed

A unit name is accepted as a type (p_ty maps it to u64): the ELF is byte-identical with units erased. Plain u64 mixes freely (gradual adoption).

Error codes (units.tl:1-80): 110 store unit B into A; 111 A+B, A-B or compare of different units; 112 argument unit mismatch; 113 return mismatch; 114 unit declared twice; 115 plain u64 turned into a sealed type outside its validator; 116 sealed value passed before checked (name X under "if X != 0 {", "if X == 1 {", "if X {", or after "if X == 0 { ...return; }"; a parameter of sealed type is checked on entry); 118 until-fork unit read after a fork (fork = syscall6 56/57/58/435 or a fn returning one: nd_fork, pax_clonep); 119 loop fuel below the declared @range/@capacity bound (runs in every program). Tests: tests/units/ok_*.tl, reject_*.tl + .out (e.g. reject_pd_fork, reject_body_unchecked, reject_fuel_nounit).

Applied today: exec/abi.tl:55-68 and exec/tx.tl:476-477, 688-695 (tz_apply(v: TxValid, chain: ChainOk, sender, nonce: Nonce, gl: Gas, ...)); AaChainOk, IntrOk (node/handler.tl:1990, 2075); BodyOk, SyFin (net/resolver.tl:744, 2997); CertOk; Slot, Packed (node/pc.tl:503-504); LnLive (propose.tl:1036). Struct fields are not tracked.

For storage: unit PageId / Gen / Epoch / ByteOff / LayerId stop a page id being passed where a byte offset goes, or an epoch compared with a layer id (111/112); sealed PageOk = pg_checksum_ok(p) makes a page pointer usable only after checksum verification (predicate-sealed, 116).

### C2. Session types (src-tl/tl0c/session.tl, 2,035 lines; docs/TYPESTATE.md)

Syntax (TYPESTATE.md:14-40; runnable example tests/session/ok_tx.tl):

    session Tx {
        -> Pending by tx_open;               // start: tx_open makes a Pending
        Pending -> Validated by tx_validate; // transition: consumes Pending
        Validated -> Executed by tx_exec;
        Executed -> Committed by tx_commit;  // final state: plain copyable value
        Pending -> by tx_drop;               // end
        Validated: tx_gas;                   // use: borrows, must not consume (126)
    }
    fn tx_open(v: u64) -> Pending { ... return slot_n; }   // 0 means the step failed

States are u64 handles (0 = failed). Errors: 120 malformed or unknown function; 121 token minted outside its transition (literal 0 is any state); 122 undeclared op, signature mismatch, global or array of a state type, token passed as plain u64; 123 use after consume; 124 token dropped (live at return/break/continue/block end, unbound result, overwritten, or live across a never-returning call in an outlives; session); 125 consumed on some paths only; 126 a use consumed its argument; 127 token passed before checked non-zero. Messages look like "tl0c: error 123 line 54" (tests/session/reject_double_exec.out, reject_dropped.out = 124, reject_unchecked.out = 127). Extras: parks T; + drain D; + callers; / callees; + outlives; for tokens waiting in a global u64 table (child pids). A session may be declared in pieces (Blk at store/v2_wal.tl:52 and :1117).

Existing sessions near storage and the pipeline: Blk (store/v2_wal.tl:52-66: -> Built by v2b_built; Built -> Rooted by v2b_root; Rooted -> Logged by v2b_log; Rooted -> Durable by v2b_replayed; Rooted -> by v2b_drop; Logged -> Durable by v2b_sync; Durable -> Applied by v2b_apply; Logged -> WalSync by v2b_send; WalSync -> WalApplied by v2b_apply_fly; WalApplied -> Applied by v2b_land; kept-layer variants :1117-1121; driven by v2_finalize :468-500, which is already "root before log before apply, exactly once"), Merge (v2_merge.tl:15-22: Planned -> Written -> Synced -> Flipped -> done, cancel from Planned), V2MJob (:228, merger pid parked in v2m_job, drain v2m_abort, outlives), V2Pin (:240: -> Pinned by v2e_take; Pinned -> by v2e_unpin), V2rRound (v2_root.tl:1665), Build (node/propose.tl:2726: -> Selected by pr_begin; Selected -> by pr_end), PxWorker (import.tl:1747), FxChild, RcWorker, KvCkpt/KvLog (store/kv.tl:1786, 1904), TxJournal, VtSlot, SvNotar/SvNull/SvFin, RvWant. Table of applied sessions: TYPESTATE.md:205-232.

### C3. How one would use them

(i) Block pipeline Intake -> Selected -> Executed -> Rooted -> Sealed -> Committed:

    session BlockPipe {
        -> Intake    by bp_intake;
        Intake   -> Selected  by bp_select;
        Selected -> Executed  by bp_exec;
        Executed -> Rooted    by bp_root;
        Rooted   -> Sealed    by bp_seal;
        Sealed   -> Committed by bp_commit;     // Committed final: copyable
        Intake -> by bp_drop_i;  Selected -> by bp_drop_s;
        Executed -> by bp_abort_x;  Rooted -> by bp_abort_r;   // every non-final state needs an end path (124)
        Rooted: bp_root_hash;                   // use: read root without consuming
    }

bp_seal takes a Rooted only, so sealing an Executed block is 112/122; a second bp_commit(sealed) is 123; an error return that leaves a Rooted live is 124; skipping the "if r == 0" check after a failed bp_root is 127. The storage half already exists as Blk; BlockPipe can wrap it (bp_root calls v2b_root, bp_commit calls v2b_land). When stages are different processes, tokens cannot travel (see C4): type each process's local lifecycle and hand over by writing the block id into a shared ring.

(ii) Storage handles. Reader slot: today V2Pin only models take -> unpin (v2_merge.tl:240); v2e_reserve returns a plain u64 and v2e_hold is untyped (a reader that holds forever). Fuller model: session RdSlot { -> Reserved by v2e_reserve; Reserved -> Pinned by v2e_take; Pinned -> Joined by rd_join; Joined -> by v2e_release; Reserved -> by v2e_release_unused; parks rd_pid; drain rd_exit; callers; outlives; } (copy PxWorker, import.tl:1747), so an exit that forgets to kill and reap a reader is 124, and give bp_root a Joined parameter (fn bp_root(b: Executed, j: Joined) -> Rooted) so root before join is 112/122. Write batch: session Batch { -> Open by wb_open; Open -> Staged by wb_stage; Staged -> by wb_commit; Staged -> by wb_abort; Open -> by wb_abort0; } (compare TxJournal, V2rRound): double commit 123, leak on early return 124, commit after unchecked failed stage 127.

### C4. Limitations

* Per-function (intraprocedural): tokens are followed through a function's paths; across calls only through declared transitions/uses (a callee taking a state that is neither is 122).
* Tokens cannot be globals or array elements as states (122; TYPESTATE.md:82). A table of tokens needs parks T; (T a global [u64; N]) with park/unpark transitions, and only the session's transitions may store into T. Struct fields are not tracked.
* Fork / process boundary: tokens are u64, but tl0c treats a fork's child branch as holding nothing (the start "-> Live by fork_fn" returns 0 in the child: TYPESTATE.md:140-145; session.tl:1106). A token cannot be passed to another process: a reader child mints its own from a plain slot id in shared memory (v2e_take(slot) is a start taking a plain u64, v2_merge.tl:326). unit ... until fork (118) is the only fork-aware rule and is for units. Inter-process protocols (ring handshakes, barriers, liveness) are not expressible: TYPESTATE.md:242 ("A session can say how a wait ends ... never that it ends"; shared-memory words are not a global array parks can name). Orderings can partly be encoded with @effect/@after (#629 vpx_bseen_629).
* No match on states; failure = token 0, check before advancing; no generics over sessions; outlives; needs a drain that never returns.
* Zero-cost: ELF byte-identical with states written as u64 (TYPESTATE.md:8-11).

### C5. Gates a new storage engine must pass

* **Checks on by default** (docs/ARCHITECTURE.md:1291-1330; src-tl/tl0c/checked.tl:1-30): every function is checked unless @trusted("reason") or its file ends with @legacy;. A checked function gets the @total rules (65 trap sites incl. raw load64/store64/syscall6, 66 calls only checked or @trusted, 67 no unproven recursion). New files must be written checked (no @legacy;): raw memory through @span/@pre accessors (src-tl/lib/mem.tl, mpt_sl/mpt_slw store/mpt.tl:165+, pf_r64/pf_w64), loops with provable fuel, counters with @capacity. Status today: store/v2*.tl, uring.tl, vpx.tl, par_ahead.tl, state_disk2_{ev,kept,rd}.tl are checked; import.tl, state_disk2.tl, fpx.tl, rpc_workers.tl, store/state.tl, kv.tl, filedisk.tl and others are still @legacy;.
* **scripts/meter.sh --check** (scripts/meter.sh:1-108): lexes every src-tl/**/*.tl except src-tl/tests and src-tl/bench*, counts function lines as checked / trusted / legacy and fails if (a) the checked share is below "Ratchet: checked >= X.Y%" at docs/ARCHITECTURE.md:1648 (currently 47.0%; a new @legacy; file lowers the share), or (b) the @trusted functions differ from the table between <!-- trusted:begin --> and <!-- trusted:end --> (ARCHITECTURE.md:1824-3139). Every new @trusted function needs a row  | path | fn | reason |  in that table, in C-locale file order, reason text identical. A gen0 module counts as proven only if regenerated byte-identically.
* **scripts/scorecard.sh --check** vs docs/scorecard.txt (scorecard.sh:1-35; scorecard.txt:1-25): absolute counts only: max hand_written_lines 45634, trusted_lines 7848, trusted_fns 950, forwarders 90, legacy_files 40, duplicates 12, dup_names 0, dup_renames 0, dup_bodies 12, spec_only 8, spec_only_twins 6; min proven_lines 21042. Only files in the validator build (scripts/node-devnet/build-validator.sh) or the follower build (scripts/node-follow/build.sh) are scored. For a new engine: no @legacy; file, few @trusted lines (raw syscall leaves are the cost), unique function names across a build (dup_names 0: use a file prefix), no copy-pasted bodies (dup_bodies, normalised), no @trusted forwarder wrappers (forwarders max 90). Storage-axis rows ("storage <axis.metric> <impl> <dataset> <value> <unit> <group> <cold> <mem_cap>", 9 fields, scorecard.sh:38-50) are format-checked only, not ratcheted.
* Convention for typed protocols: tests/session and tests/units ok_/reject_ pairs, tests/bugrev for a reintroduced bug that must fail with an error number on a given line (docs/BUGS.md:1-10), a row in TYPESTATE.md's applied table.
