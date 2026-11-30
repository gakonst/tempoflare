# How Rust tempo (tempo v1.19.0 on reth 2.11.0) reaches ~24k tx/s cold on bloated state, and where it stops

Author: swarm agent 1 (reth_pipeline), 2026-11-26.
Sources read (all on the shared hosted Hand):

- tempo at **697ea978e6** ("chore(release): prepare v1.19.0", tag tempo/v1.19.0), cloned at ~/src/tempo. This is the binary REAL_STATE.md benchmarks ("Rust tempo 1.19.0 (697ea978)", docs/REAL_STATE.md:18).
- reth at **31d05e14329ec25e0d559f901502c959aa04ddd8** (Nov 13 2026, Cargo version **2.11.0**), the rev tempo 697ea978 pins in its Cargo.toml (lines 203, 264, 292), fetched at ~/src/reth.
- tempolang main **4f98d366** (docs/REAL_STATE.md, docs/PERF.md), zempo **32daf1b** (~/src/zempo).

> **Correction to the brief.** "reth v1.19.0" does not exist as a reth tag (reth tags go to v2.11.0). "Tempo Version: 1.19.0" is *tempo's* version; it runs **reth 2.11.0** (rev 31d05e14). That reth is very different from reth 1.x: it uses **evm2** (alloy-rs/evm2 rev 66687c18, with a JIT) instead of revm, **storage v2** (hashed state as the canonical state, RocksDB for history indices, static files for changesets/receipts), a preserved cross-block sparse trie, a 4 GB cross-block execution cache, and payload-builder sharing of both. Everything below is about that version.

Every reth/tempo file path below is relative to that repository at the commit above. "Measured" numbers are cited from tempolang docs (I ran no benchmarks). Derived numbers show their arithmetic; estimates are marked **(est.)**.

---

## 0. The answer in one screen

1. **On a lone validator, every transaction is executed once on one thread** (tempo's \`payload-builder\` thread). The built block is handed to reth's engine as an already executed block (\`InsertExecutedBlock\`), so the engine never re-executes it (\`crates/node/builder/src/launch/engine.rs:416-421\`, \`crates/engine/tree/src/tree/mod.rs:1605-1650\`). Consensus later delivers the block with \`new_payload\`, which finds it already in the tree.
2. **Everything else runs beside that thread, in parallel:**
   - 8 \`prewarm\` threads run the next pool transactions speculatively against the parent state. Their only job is to fill the shared 4 GB cross-block execution cache, so the builder's reads hit memory (tempo \`crates/payload/builder/src/prewarming.rs:30-160, 395-440\`).
   - The state root is computed **while the block executes**. The builder's EVM state hook sends each tx's state diff to reth's sparse-trie task. One thread hashes the keys, the account trie stays on its own thread, storage tries are updated in rayon jobs, and blinded paths are fetched by **32 storage + 32 account proof workers** over MDBX (\`crates/engine/tree/src/tree/state_root_strategy/sparse_trie.rs:38-116\`).
   - The tx and receipts roots are built on \`builder-roots-task\` as each tx completes (tempo \`lib.rs:448, 761, 1133-1190\`).
   - Persistence is a separate thread. It writes ~20 blocks at a time, in one MDBX write transaction plus static files and RocksDB written in parallel, with one durable commit (tempo sets \`persistence_threshold=25\`, \`bin/tempo/src/defaults.rs:204\`).
   - Pool admission (JSON-RPC decode, signature recovery, and an EVM validation pass per tx with a shared state cache) runs on ~20 tokio threads.
3. **The state is mostly not cold in this benchmark.** txgen's tip20 preset sends from and **to** the same 1,000-account pool, with \`valid_for_secs: 10\` (tempo \`contrib/bench/txgen/presets/tip20.yml\`). So the 10 GiB of bloat holders are almost never read. What a tx touches is:
   - the hot sender/recipient balances (4 tokens × 1,000 users);
   - the fee-manager slots;
   - **3 random slots in the expiring-nonce maps** (seen[new], seen[old], ring[ptr]; 3M ring + ~3M seen entries, ~366 MiB of bloat, tempo \`crates/precompiles/src/nonce/mod.rs:123-170\`);
   - the upper levels of the four 42M-leaf token storage tries.

   Rust reads **416 B/tx cold, 122 B/tx warm** from the device on m4-metal-large (docs/REAL_STATE.md, "m4-metal-large, and d8630e8c halves disk2's load"). That is ~10 MB/s, or ~2.5k IOPS at 24k tx/s: nothing for an NVMe. Rust also loses only 2% from 10 GiB to 75 GiB (26,300 → 25,807 cold, REAL_STATE.md:339).
4. **What caps Rust is its total CPU, not storage.**
   - On m4-metal-large with \`CPUS=0-7\`, Rust used **1,437 s of node CPU for 24,240 cold + 23,899 warm tx/s over 2×90 s**. That is (24,240+23,899)×90 = 4.33M tx → **~332 µs of CPU per included tx**. 1,437 s is **99.8% of the 8 cores × 180 s** = 1,440 core-seconds available (derived; assumes the CPU figure covers the two 90 s phases, as its label "Node CPU, both phases" says).
   - On dev-georgios (Zen 5) it was 1,193 s for ~5.09M tx = **~234 µs/tx** (REAL_STATE.md:1086-1105).
   - The serial chain is only ~11.6 µs/tx on the builder thread (dev-georgios). The rest is parallel overhead:
     - intake/RPC: ~82 µs/tx;
     - speculative prewarm execution: ~23 µs/tx;
     - proof workers: ~37 µs/tx;
     - rayon trie jobs: ~38 µs/tx;
     - persistence: ~11 µs/tx.
5. **Implication for a 4x design (≥100k tx/s on the same 8 node cores):**
   - The total CPU budget is **8 cores / 100k = 80 µs per tx, all threads included**, and the serial budget is ≤10 µs.
   - Rust spends ~4x the total on m4-metal-large (332 µs), and ~1x the total on intake alone (82 µs on Zen 5).
   - Beating Rust 4x is mainly a matter of **CPU per transaction across the whole node** (intake, execution done once, roots, persistence), with storage reads kept off the critical path. A clever store alone will not do it, because Rust is not waiting on the disk.

---

## 1. Block building in tempo (payload path)

### 1.1 Who triggers a build and how long it may run

- Consensus (commonware simplex) calls \`propose\` in \`crates/consensus/src/consensus/application/impl.rs:495\`.
  - It opens a proposal window and asks the shared estimator for a **return budget** (\`impl.rs:190-206\`, \`estimator.start_proposal\`).
  - It passes \`build_budget = return_budget − elapsed\` to the payload attributes (\`with_payload_build_budget\`, \`impl.rs:206\`).
  - The estimator lives in \`crates/payload/types/src/estimator/\`. Defaults are \`DEFAULT_TARGET_BLOCK_TIME = 550 ms\` and \`DEFAULT_NETWORK_BUDGET = 50 ms\` (\`estimator/config.rs:7-9\`).
  - The measured block cadence in REAL_STATE is **~290-310 ms p50**. I did not find which flag or learned budget gives that instead of the 550 ms default (open question).
- After building, \`propose\` sleeps until \`return_budget − validation_latency\` before returning the proposal (\`impl.rs:233-256\`). That pacing is part of why blocks are ~290 ms apart and not "as fast as the builder can go".
- The executor actor resolves the payload from reth's payload builder service (\`crates/consensus/src/executor/mod.rs:276-285\`, \`resolve_kind(.., WaitForPending)\`).
- Bench flags: \`--engine.share-execution-cache-with-payload-builder\`, \`--builder.disable-prewarming=false\` (prewarm on), \`--consensus.verification-mode deferred\` and txpool limits of 200k (\`bench-e2e.nu:28-47\` at 697ea978), plus \`--builder.gaslimit 1e12\` (effectively unbounded; tempolang \`scripts/storage/txgen.nu:35\`). So **blocks are bounded by the time budget, not gas**.
- tempo engine defaults (\`bin/tempo/src/defaults.rs:201-221\`):

  | Setting | Value |
  |---|---|
  | \`persistence_threshold\` | 25 |
  | \`num_state_masking_blocks\` | 10 |
  | \`suppress_persistence_during_build\` | true |
  | \`share_sparse_trie_with_payload_builder\` | true (needs \`--builder.max-tasks 1\`, \`bin/tempo/src/lib.rs:286-293\`) |
  | \`share_execution_cache_with_payload_builder\` | true |

### 1.2 \`build_payload\` (tempo \`crates/payload/builder/src/lib.rs:261-1130\`)

1. **State setup** (\`lib.rs:304-331\`). Open a state provider at the parent hash and wrap it in reth's \`CachedStateProvider\` over the **shared cross-block execution cache** (\`execution_cache.cache()\`). The provider is an overlay of in-memory unpersisted blocks over MDBX, \`reth-storage-overlay\`. Every read is: fixed_cache → overlay of in-memory blocks → MDBX.
2. **EVM**: \`evm_config.with_jit_support()\` (evm2 with a native JIT, tempo \`crates/evm/src/jit.rs\`), with \`create_executor\` (\`lib.rs:429-431\`).
3. **State-root hook** (\`lib.rs:435-438\`):

   \`\`\`
   executor.set_state_hook(move |state| hook.on_state(state))
   \`\`\`

   The \`state_root_handle\` is the engine's sparse-trie task, which reth prepared for the builder on the FCU (\`crates/engine/tree/src/tree/state_root_strategy/mod.rs:982-1010\`, \`prepare_payload_builder\`, which takes the **preserved sparse trie** of the previous block).
4. **Roots task**: \`spawn_roots_task\` (\`lib.rs:448, 1133-1190\`) runs on \`builder-roots-task\` and builds the transactions and receipts roots plus the encoded block as each \`(tx, receipt)\` arrives (\`lib.rs:761\`).
5. **Transaction source** (\`lib.rs:455-490\`):
   - \`pool.best_transactions_for_block(attributes, timestamp)\` (\`lib.rs:216\`) gives tempo's lane-ordered best iterator (\`crates/transaction-pool/src/best.rs\`, \`tt_2d_pool.rs\`; lanes are \`AASequenceId\` 2-D nonce sequences).
   - With prewarming on and \`--builder.parallel\` off (the bench's case; \`parallel\` defaults false and is "still in development", \`crates/node/src/node.rs:130-132, 196-198\`), it is wrapped as \`StateAwareBestTransactions(BestTransactionsPrewarming)\`.
6. **The fill loop** (\`lib.rs:509-761\`):
   - per tx: check the budget plan (\`plan.exhausted\`, which reserves predicted builder-finish and validator work), the gas/general-gas/RLP-size limits, the payment classification (\`is_payment_v3\`), then
   - \`executor.execute_transaction_without_commit\` + \`commit_transaction\` (\`lib.rs:657-664\`).
   - When \`--builder.parallel\` is on, a prewarmed tx instead carries a recorded **storage-action replay** and is applied with \`execute_transaction_with_actions\` (\`lib.rs:648-655\`). This is off in the bench.
   - If the pool is dry and budget is left, it sleeps 1 ms and retries (\`lib.rs:544-548\`).
7. **Finish** (\`lib.rs:785-905\`):
   - drop the roots sender;
   - \`executor.finish()\`;
   - take the hashed post-state from the handle;
   - **wait for the sparse-trie state root** (\`handle.state_root()\`, metric \`sparse_trie_state_root_wait_duration_seconds\`, \`lib.rs:814-850\`); fallback: synchronous \`state_root_with_updates\`;
   - assemble the block.
8. **Hand-off**: the payload carries \`BuiltPayloadExecutedBlock\` (\`lib.rs:1111-1120\`). reth's launcher inserts it into the engine tree as executed (\`crates/node/builder/src/launch/engine.rs:416-421\` → \`EngineApiRequest::InsertExecutedBlock\` → \`tree/mod.rs:1605-1650\`). The engine's own \`newPayload\` path (prewarm, BAL, \`reuse.rs\` result reuse, txpool prewarm) is therefore **not** on a lone validator's path. It runs on followers.

### 1.3 Builder prewarm (tempo \`crates/payload/builder/src/prewarming.rs\`)

- A coordinator thread \`builder-prewarm\` (\`prewarming.rs:58-72\`) pulls from the pool iterator with lookahead **2 × pool threads** (\`prewarming.rs:128-133\`). It spawns each tx on reth's \`prewarming_pool\` (8 \`prewarm\` threads at \`CPUS=0-7\`) while forwarding the tx in order to the builder.
- Each worker keeps one EVM over \`CachedStateProvider::new_prewarm(...)\`, which **fills the shared cache on a miss** (\`prewarming.rs:395-440\`). It has the nonce and balance checks disabled, executes the tx (\`evm.transact\`) and **throws the result away** (\`prewarming.rs:194-213\`).
- Expiring-nonce txs get a predicted ring offset (\`set_expiring_nonce_idx\`, \`prewarming.rs:96-104, 190-191\`), so the prewarm reads the ring slot the builder will read.
- Net effect: **each tx is executed twice** (prewarm and builder) and EVM-validated once more at admission. The builder's state reads become fixed_cache hits, hiding MDBX/page-cache latency behind 8 parallel threads.

### 1.4 The tip20 transfer path (what one benchmark tx does)

The preset is tempo \`contrib/bench/txgen/presets/tip20.yml\`:

- type \`tempo\` (0x76 AA), \`expiring_nonce: true\`, random 64-bit nonce (TIP-1106), \`valid_for_secs: 10\`;
- \`fee_token\` 0x20c0…0 (pathUSD);
- \`transfer(random user, 1)\` on a random one of the tip20 tokens;
- senders **and recipients** from the \`users\` pool (\`TXGEN_ACCOUNTS\`, 1,000 per phase in REAL_STATE).

Storage it touches (tempo \`crates/precompiles/src/\`):

- **Expiring nonce** (\`nonce/mod.rs:123-170\`): read \`seen[hash]\`, \`ring_ptr\`, \`ring[ptr]\`, \`seen[old_hash]\`; write \`seen[old]=0\`, \`ring[ptr]=hash\`, \`seen[hash]=valid_before\`, \`ring_ptr+1\`.
  - Capacity is 3,000,000 from T11 and the max expiry is 300 s (\`crates/hardfork/src/lib.rs:343-363\`).
  - The keys are keccak of a tx hash or an index, so **3 random leaves per tx** sit in a storage trie of ~6M leaves, and the ring slot is visited only once per wrap (3M / 24k tx/s ≈ 125 s), so it is always cold.
- **TIP20 \`transfer\`** (\`tip20/mod.rs:865-880\` → \`_transfer\` \`:1332-1370\`):
  - \`validate_transfer\` (\`:1189\`): pause flag, TIP-403 policy (registry reads), receive policy;
  - \`handle_rewards_on_transfer\` (\`tip20/rewards.rs:274\`);
  - \`decrement_balance(from)\` and \`increment_balance(to)\` (\`:1140-1160\`); Transfer event.
- **Fee**: \`TipFeeManager::collect_fee_pre_tx\` / \`collect_fee_post_tx\` (\`tip_fee_manager/mod.rs:158, 234\`) debit the payer's pathUSD balance and credit the collected-fee slot (one hot slot shared by every tx).
- **Count**: ~10-15 SLOAD/SSTORE per transfer **(est., from the code paths above)**. Of the ~8 written leaves, ~3 are random nonce-map leaves and ~5 are hot.

---

## 2. reth's engine-tree pipeline (2.11.0)

### 2.1 Diagram (lone validator, steady state)

\`\`\`mermaid
flowchart LR
  RPC[tokio-rt x20: eth_sendRawTransaction, decode, recover, EVM validation with shared StateCache] --> POOL[(tempo txpool: lanes, 2-D nonces)]
  POOL --> PW[builder-prewarm coordinator]
  PW --> PRE[prewarm x8: speculative execute, fill 4 GB fixed_cache]
  POOL --> B[payload-builder thread: execute each tx once, sequential, evm2+JIT]
  PRE -. warms .-> CACHE[(cross-block execution cache, fixed_cache 4 GB)]
  CACHE --> B
  B -- per-tx EvmState via state hook --> H[trie-hashing thread: keccak keys]
  H --> ST[sparse-trie thread: account trie, coordination]
  ST -- blinded paths --> PROOF[proof-strg x32 / proof-acct x32: multiproofs over MDBX trie + hashed tables]
  PROOF --> ST
  ST -- storage tries --> RAY[rayon cpu pool x8: storage trie passes + hashing]
  B -- tx, receipt --> R[builder-roots-task: tx + receipts roots]
  B -- finish: wait root --> BLK[block assembled]
  ST --> BLK
  BLK -- InsertExecutedBlock --> TREE[engine tree: in-memory chain, overlay]
  TREE -- every ~21 blocks --> PERS[persistence thread: MDBX rw txn + static files + RocksDB on storage pool x16, one durable commit]
\`\`\`

### 2.2 Prewarming (engine path, for followers)

\`crates/engine/tree/src/tree/payload_processor/prewarm.rs\` (1,532 lines) and \`reuse.rs\` (1,896 lines):

- For a block received via newPayload, prewarm workers execute its txs in parallel against the parent state, **record every DB read**, and fill the cache.
- When the sequential execution reaches a tx whose recorded reads still match, it **commits the prewarm result instead of re-executing** (\`reuse.rs:1-20\`).
- Balance-only conflicts (fee credits, value transfers) are rebased instead of invalidating the result.
- \`txpool_prewarm/\` even executes pool txs on top of the parent before the block arrives, in a predicted environment (\`txpool_prewarm/mod.rs:1-5\`; results capped at 64 MiB, \`reuse.rs:57\`).
- Disabled for EIP-8037 multidimensional gas (\`reuse.rs:73-76\`).
- \`SMALL_BLOCK_TX_THRESHOLD = 5\` (\`payload_processor/mod.rs:53\`).
- On a lone validator only tempo's builder prewarm (§1.3) runs. It warms caches only, with no result reuse unless \`--builder.parallel\`.

### 2.3 Cross-block execution cache

\`crates/engine/execution-cache/src/cached_state.rs\`:

- Uses \`fixed_cache\` (lock-free, direct-mapped buckets aligned to 128 B, epoch-tagged for O(1) invalidation, \`:26-79\`).
- Holds account, storage and code caches. The size defaults to **4 GiB** on 64-bit (\`crates/engine/primitives/src/config.rs:88-96\`).
- Canonical execution does not fill it on a miss (the EVM's own \`State\` caches within the block). After each block it is updated from the BundleState (\`on_inserted_executed_block\`, \`payload_processor/mod.rs:533\`). Prewarmers fill it on a miss (\`CacheFillMode\`, \`cached_state.rs:83-93, 287\`).
- The builder and the engine share it (\`--engine.share-execution-cache-with-payload-builder\`).
- REAL_STATE reports Rust's **peak RSS 0.35 GB** and **peak cgroup memory 19.4 GB** on m4-metal-small (REAL_STATE.md:55, ~92). The cgroup figure includes page cache of the 27.7 GB datadir under \`MEM_CAP=24G\`.

### 2.4 Sparse-trie task (state root concurrent with execution)

\`crates/engine/tree/src/tree/state_root_strategy/sparse_trie.rs\` (2,561 lines), doc at \`:38-116\`:

- **Input stream.** The builder's state hook sends one \`StateRootMessage::StateUpdate(EvmState)\` **per transaction** (\`crates/trie/parallel/src/state_root_task.rs:19-29\`). \`run_hashing_task\` (\`sparse_trie.rs:284-323\`) converts each to a \`HashedPostState\` (keccak of every touched address and slot) on its own thread, then forwards it to the task.
- **Task thread** (\`sparse-trie\`):
  - buffers leaf updates and applies them in batches;
  - updates the **account trie on this thread only**;
  - checks each touched address's **storage trie out** into an independent rayon job (\`spawn_storage_jobs\`, \`:921-960\`; at most one job per address);
  - when a leaf update hits a **blinded** (not yet revealed) node, queues a proof target;
  - account updates wait until their storage root is final (\`promote_pending_account_updates\`, \`:1033\`).
- **Proof workers** (\`crates/trie/parallel/src/proof_task/mod.rs:1-24\`):
  - \`ProofWorkerHandle::dispatch\` splits targets into storage jobs (one account's storage trie each) and account jobs, chunked by \`DEFAULT_MULTIPROOF_TASK_CHUNK_SIZE = 5\` (\`config.rs:36\`);
  - workers are pre-spawned with their **own MDBX read transactions**. The pools are \`proof-strg\` and \`proof-acct\`, each **4 × cpu pool threads = 32** at 8 cores (\`crates/tasks/src/runtime.rs:1009-1026\`);
  - they read \`StoragesTrie\`/\`AccountsTrie\` + \`HashedStorages\`/\`HashedAccounts\` through an immutable in-memory overlay of unpersisted blocks (\`reth-storage-overlay\`, \`multiproof_calculator.rs\`);
  - the large thread counts exist to get I/O and decode parallelism out of **synchronous mmap reads** (MDBX has no async I/O).
- **Finish** (\`:103-112\`): after the finish marker, drain proofs and storage jobs, restore the storage tries, compute the final root and \`TrieUpdates\`. The builder only waits for this tail.
- **Preserved across blocks** (\`state_root_strategy/mod.rs:640-800\`):
  - the whole \`SparseStateTrie\` is handed to the next block (\`into_trie_for_reuse\`), anchored at the parent root;
  - nodes carry an epoch (block number of last modification), and after persistence makes blocks durable, \`trie.prune(prune_before)\` turns nodes last modified before the oldest in-memory block into hash stubs and evicts whole idle storage tries (\`crates/trie/sparse/src/state.rs:479-487\`; \`sparse_trie_prune_target\` \`mod.rs:869-888\`);
  - so hot paths (the 1,000 users' balances, the fee slot, \`ring_ptr\`) stay revealed, and **random nonce-map leaves must be re-proved from MDBX every block** (~3 per tx → ~21k proof paths per 7,000-tx block, **est.**).
- **Fallback**: if the task times out (\`DEFAULT_STATE_ROOT_TASK_TIMEOUT = 1 s\`, \`config.rs:56\`), a sequential root is spawned.
- **Parallel state root without the task** (\`reth-trie-parallel\`, \`ParallelStateRoot\`, storage roots in parallel then the account trie walk) is the engine's fallback strategy. It is not on the lone-validator path when the shared sparse trie is on.

### 2.5 Persistence

- **Trigger** (\`tree/mod.rs:2250-2283\`): when canonical in-memory blocks > \`persistence_threshold\` (tempo: **25**), persist up to \`head − memory_block_buffer_target\` (**5**). That is ~20-21 blocks per batch, roughly every ~6 s at 290 ms blocks (derived). Trie tables lag a further \`num_state_masking_blocks\` (tempo: **10**).
- \`suppress_persistence_during_build\` means persistence does not *start* while a payload build is active.
- Backpressure: the engine stops draining its input when persistence is running and blocks beyond the buffer ≥ threshold (\`MIN_PERSISTENCE_BACKPRESSURE_THRESHOLD = 16\`, \`tree/mod.rs:500-512\`, \`config.rs:14\`).
- **Write** (\`crates/engine/tree/src/persistence.rs:163-224\` → \`DatabaseProvider::save_blocks\`, \`crates/storage/provider/src/providers/database/provider.rs:537-700\`):
  - one MDBX RW transaction;
  - static-file writes (headers, txs, receipts, senders, changesets) and RocksDB writes (account/storage history indices, tx-hash → number) run **in parallel on the \`storage\` rayon pool (16 threads)** with the MDBX writes (\`provider.rs:~626-660\`);
  - MDBX gets hashed state (\`HashedAccounts\`, \`HashedStorages\`) and trie nodes (\`AccountsTrie\`, \`StoragesTrie\`);
  - then \`provider_rw.commit()\` once, then the BAL store flush.
- **fsync**: MDBX defaults to \`SyncMode::Durable\` (\`crates/storage/db/src/implementation/mdbx/mod.rs:158\`), so **one durable commit per ~20-block batch**. Finalized/safe markers ride on the next save to avoid extra fsyncs (\`persistence.rs:58-62\`).
- REAL_STATE: Rust's datadir is **27.7 GB** for the 10 GiB dump and import write amplification is **8.07x** device/dump (REAL_STATE.md:55-60).

---

## 3. Storage layout and what a read costs

### 3.1 Tables (storage v2, the default: \`crates/node/core/src/args/storage.rs:43-61\`; \`init-from-binary-dump\` requires v2, tempo \`crates/state-bloat/src/import.rs:277-281\`)

- **What goes where** (\`crates/storage/db-api/src/models/metadata.rs:17-90\`): with \`storage_v2\`, hashed state is the canonical state (no PlainState reads); receipts, senders and changesets go to static files (nippy-jar); account/storage history and tx-hash numbers go to RocksDB.
- **MDBX tables** (\`crates/storage/db-api/src/tables/mod.rs:398-504\`):

  | Table | Key | Value |
  |---|---|---|
  | \`HashedAccounts\` | keccak(address) B256 | \`Account\` (compact) |
  | \`HashedStorages\` | DupSort: key keccak(address), subkey keccak(slot) | \`StorageEntry\` (subkey + compact U256) |
  | \`AccountsTrie\` | \`StoredNibbles\` path | \`BranchNodeCompact\` (state/tree/hash masks + child hashes) |
  | \`StoragesTrie\` | DupSort: keccak(address), subkey \`StoredNibblesSubKey\` | branch node |
  | \`Bytecodes\` | code hash | bytecode |

  **Only branch nodes are stored. Leaves are recomputed from the hashed tables.**
- **One storage read** in v2 (\`crates/storage/provider/src/providers/state/latest.rs:302-321\`): two keccaks (address, slot), a fresh dup cursor, then \`seek_by_key_subkey\`. The read path is fixed_cache → in-memory overlay → MDBX.

### 3.2 Depth estimates for the bench state (est.)

**Inputs:**

- The dump is 4 tokens (\`--token 0..3\`, tempolang \`scripts/storage/setup.sh:101-102\`) at 64 B per balance entry (tempo \`crates/state-bloat/src/generate.rs:132-140\`). So 10 GiB ≈ **168M balance slots, ~42M per token**, and 100 GiB ≈ 1.68B (~420M per token).
- Plus the nonce maps (~6M slots).
- MDBX page size is the OS page clamped to [4 KiB, 64 KiB] = **4 KiB** on x86 (\`crates/storage/db/src/utils.rs:6-17\`).

**HashedStorages:**

- A token's slots are the duplicates of one key, so they live in a nested B+tree whose entries are the dup values (32 B subkey + ~4 B value + ~8 B node header ≈ 44 B). That gives ~90 entries per page (bulk-loaded by import with \`append_dup\`, so nearly full).
- 10 GiB: 42M/90 ≈ 470k leaf pages per token (~1.8 GiB) under ~5.3k branch pages (~21 MB per token).
  - Depth ≈ 1-2 main-tree levels + 4 nested levels.
  - All branch pages fit in page cache, so **a cold slot read is ~1 random 4 KiB leaf-page fault**. The remaining ~5 page binary searches hit memory.
- 100 GiB: ~4.7M leaves per token and ~53k branch pages per token (~210 MB; ~0.85 GB for 4 tokens).
  - Depth +1 (nested 5).
  - Branches still cacheable under 24 GiB, so it is still **~1 leaf fault per cold read**.

**StoragesTrie:**

- For a 42M-leaf trie, log16(42M) ≈ 6.3, so a leaf sits ~7 nibbles deep. At 420M it is ~7.1, so ~8 deep.
- A proof for a blinded leaf reads the stored branch nodes below the revealed frontier: each is a dup-cursor seek (B+tree descent) plus the leaf from HashedStorages. That is **~2-4 seeks per freshly touched random slot (est.)**.

**Page-cache dependency:**

- MDBX is mmap'd. A miss is a synchronous page fault at queue depth 1 per thread, so reth's I/O parallelism equals its thread count (8 prewarm + 64 proof workers).
- Page cache counts against \`MEM_CAP=24G\` (cgroup peak 19.4 GB, above).

**Why cold ≈ warm for Rust here:**

- The read working set is ~4k hot balance slots, the ~366 MiB nonce maps and the upper trie levels. It warms in seconds.
- 416 B/tx device read cold ≈ 0.1 page per tx (REAL_STATE, m4-metal-large rows).

---

## 4. Threads, cores and the critical path

### 4.1 Pools (\`crates/tasks/src/runtime.rs:973-1045\`, at \`CPUS=0-7\`)

| Pool | Threads | Notes |
|---|---|---|
| \`cpu-NN\` (rayon) | default threads (8) | |
| \`storage-NN\` | 16 (\`DEFAULT_STORAGE_POOL_THREADS\`) | persistence writers |
| \`proof-strg\` / \`proof-acct\` | 32 each (4 × cpu) | |
| \`prewarm\` | 8 | |
| \`bal-stream\` | 8 | |
| \`state-ovly\` | 4 (\`DEFAULT_STATE_TRIE_OVERLAY_WORKER_THREADS\`) | |
| tokio \`tokio-rt\` | ~20 | |

Single named threads: \`payload-builder\`, \`builder-prewarm\`, \`builder-roots-task\`, \`trie-hashing\`, \`sparse-trie\`, \`engine\`, \`persistence\`, \`mdbx-rs-txn-mgr\`.

### 4.2 Measured CPU split

Cited from REAL_STATE.md:1086-1105: dev-georgios, bloat10gf, one run, cold 28,172 / warm 28,390 tx/s, 1,193 s CPU. Per-tx figures are derived with ≈5.09M included txs = (28,172+28,390)×90 s.

| Threads | CPU s | µs per included tx | What |
|---|---|---|---|
| tokio-rt (20) | 419 | ~82 | RPC + txpool validation |
| rayon (8) | 193 | ~38 | sparse-trie storage passes, hashing, misc parallel work |
| prewarm (8) | 116 | ~23 | speculative execution to warm caches |
| storage (16) + proof-strg (32) + proof-acct (32) | 186 | ~37 | multiproofs, persistence writers |
| payload-builder | 59 | **~11.6** | **the only serial execution** |
| persistence | 54 | ~10.6 | off the block path |
| mdbx txn mgr, builder-roots, sparse-trie, state-ovly, txpool maintenance, engine, trie-hashing | 113 | ~22 | rest of the block path |
| **Total** | 1,193 | **~234** | |

**On the bench box** (m4-metal-large, EPYC 9254 Zen 4 ~4.15 GHz, REAL_STATE "m4-metal-large, and d8630e8c halves disk2's load"): 24,240 cold / 23,899 warm, **1,437 s** of CPU. That is **~332 µs/tx** and **~100% of 8 cores** over the 180 s of load (derived as in §0). Later boxes reproduce it (1,437-1,440 s; 22,872-24,438 cold).

### 4.3 Per-tx critical path (derived)

- Builder thread: pool iterator next + checks + execute (cache hits) + commit + state-hook send + roots send ≈ **11.6 µs/tx** on Zen 5. Scaled by clock to the 9254 it is ~14 µs **(est.)**. That is the only serial per-tx work.
- At ~7,000 tx per block that is ~80-100 ms of a ~290 ms block (derived). The builder is **not** saturated. The estimator stops filling early to reserve builder finish and validator replay, and consensus sleeps until the return target.

### 4.4 Per-block critical path

FCU → \`prepare_payload_builder\` (take the preserved trie) → fill loop → \`executor.finish()\` → **wait for the sparse-trie tail** (last batches, proof drain, final hashing) → assemble block (roots already built) → return proposal after pacing sleep → InsertExecutedBlock → (notarize/finalize) → next FCU.

Persistence is off-path except for backpressure.

### 4.5 Why Rust stops at ~24k on the box

8 cores × 1 s / 332 µs = **24.1k tx/s**: the measured rate (derived). The cap is aggregate CPU of a design that:

- executes each tx ~2.5 times (admission validation, prewarm, builder);
- re-proves random trie paths every block through B+tree cursors on 64 threads;
- spends ~82 µs/tx on JSON-RPC + pool admission.

Faster cores raise it (34.6k on Zen 5 with the same 8 cores). More state size barely lowers it (−2% at 75 GiB).

---

## 5. Rust numbers in tempolang docs (all cited)

| Host / dataset | Cold tx/s | Warm tx/s | Block p50 | Device read/tx cold/warm | Node CPU | Source |
|---|---|---|---|---|---|---|
| m4-metal-small, bloat10gf | 26,300 | 25,457 | 296 ms | 380/103 B | 1,313 s | REAL_STATE.md:47-60 |
| m4-metal-small (d8630e8c session) | 25,727 | 25,006 | 298 ms | 388/105 B | 1,312 s | REAL_STATE.md:86-93 |
| **m4-metal-large (bench box)** | **24,240** | **23,899** | 290 ms | 416/122 B | **1,437 s** | REAL_STATE.md:115-122 |
| m4-metal-large, later rows | 22,872-24,438 | 22,826-23,923 | | 416-428 / 72-123 B | 1,437-1,440 s | REAL_STATE.md:169-240 |
| dev-georgios, bloat10gf funded | 34,663 | 33,405 | 309 ms | 0.47 KB | 1,278 s | REAL_STATE.md:895-910 |
| m4-metal-small, bloat75gf | 25,807 | | | | | REAL_STATE.md:242-339 |

Other cited facts:

- The dev-georgios funded run had blocks of ~11,900 transfers every ~310 ms (REAL_STATE.md:911). The box has ~7,000 every ~290 ms (24,240 × 0.29, derived).
- Rust import is 485-677 s, its datadir 27.7 GB and its write amplification 8.07x (REAL_STATE.md:55-60, 121).
- The 100 GiB Rust run never finished (handoff_disk2.md).
- The bloat1gf ceiling run: Rust 30,678 cold against tempolang in-memory 16,927 (REAL_STATE.md:1046-1057).

No per-tx execution/root/seal split for Rust exists in tempolang docs beyond the thread table above. The "Rust serial chain ~10 µs/tx" in the handoff is that table's payload-builder + engine + sparse-trie + roots ≈ 105 s / 5.09M ≈ 20 µs/tx summed over 4 threads, ≤11.6 µs on any one (derived).

---

## 6. Where reth leaves performance on the table (and what caps it at 100k)

Ranked by what blocks 100k tx/s on 8 node cores (80 µs CPU/tx total, ≤10 µs serial).

1. **Intake: ~82 µs/tx (Zen 5) on tokio.**
   - JSON-RPC \`eth_sendRawTransaction\` per tx (hex + JSON + RLP decode), secp256k1 recovery, and a **full EVM validation pass per tx** (\`crates/transaction-pool/src/validator.rs:372-430, 481+\`, with a shared \`StateCache\` per admission epoch), then pool insert + listeners.
   - This alone exceeds the whole 80 µs budget.
   - A 4x design needs batch binary intake, parallel or batched recovery (zempo: chunked parallel recovery + variable-time wNAF/GLV, \`src/crypto/secp256k1_fast.zig\`), and admission checks that read only nonce/fee balance from a resident table.
2. **Execution done 2-3 times.**
   - Admission EVM, the speculative prewarm (~23 µs/tx) and the builder (~11.6 µs/tx).
   - The prewarm exists only because MDBX reads are synchronous page faults; it burns 8 threads to hide them.
   - A design that prefetches **keys** (sender, recipient balance, nonce slots are statically derivable for tip20) with batched io_uring reads, as zempo's hints do, gets the same hit rate for a fraction of the CPU.
   - The \`--builder.parallel\` replay (record actions in parallel, validate and apply serially) exists but is off and "in development".
3. **Serial builder: ~11.6 µs/tx (Zen 5), ~14 (est.) on the 9254.**
   - Even with infinite cores, one builder thread at 100% caps at **~70-86k tx/s**.
   - The pacing estimator only fills ~1/3 of each block interval, so the practical cap is lower.
   - The per-tx overhead around the EVM (iterator, \`StateAwareBestTransactions\`, budget plan, receipt clone, two channel sends, one \`EvmState\` per tx to the state hook) is a large share of that.
4. **State root by per-tx messages and re-proofs.**
   - Every tx sends its \`EvmState\` and **every touched key is keccak'd per tx** on one \`trie-hashing\` thread. That thread hashes ~10 keys per tx, ~1M keccaks/s at 100k tx/s **(est.)**, near one core's limit with scalar Keccak; zempo and tempolang use 8-way AVX-512.
   - The account trie and all coordination sit on one \`sparse-trie\` thread.
   - Random nonce-map leaves (3 per tx) are pruned after persistence and **re-proved from MDBX every block** through dup-cursor seeks on 64 proof workers. At 100k tx/s that is ~300k random proof paths per second **(est.)**.
5. **B+tree + mmap storage.**
   - Synchronous faults at QD1 per thread (I/O parallelism = thread count), 2 keccaks + a cursor per read, and COW page writes.
   - Import write amplification is 8.07x, and the datadir is 27.7 GB against tempolang disk2's 6.91 GB for the same dump.
   - **Persistence is one MDBX writer.** At 100k tx/s × ~8 changed slots ≈ **800k HashedStorages puts/s** plus trie-node and changeset writes, all in one RW txn on one thread. This is likely its hard ceiling before 100k **(est.; not measured)**. Static files and RocksDB already run in parallel.
6. **Consensus pacing.** Blocks every ~290 ms with the build stopped early to reserve builder-finish and validator time. At 100k that is ~29k tx per block, and the root tail and the block encoding grow with it.
7. **Protocol limit that any client inherits: the expiring-nonce ring.**
   - Capacity is 3M entries (T11+). A ring slot can be overwritten only after its entry expires, so sustained throughput ≤ 3,000,000 / (validity window actually used).
   - With txgen's 10 s window that is 300k tx/s. With wallets using the full 300 s maximum it is **10k tx/s** before \`ExpiringNonceSetFull\` rejections (derived from \`crates/hardfork/src/lib.rs:343-363\` and \`nonce/mod.rs:150-158\`).
   - This is worth flagging to the lead: it is a chain-parameter question, not a node one.

**What reth already does that our design must match:**

- execute once on the proposer and insert the executed block (no re-execution at finalization);
- compute the state root concurrently with execution;
- keep the upper trie and hot paths resident across blocks;
- persist off the critical path in large batches with one fsync;
- keep a cross-block value cache.

---

## 7. zempo, mojempo, ocampo, Hydro

**zempo** (tempoxyz/zempo, INTERNAL, "PoC tempo in Zig", 32daf1b, Nov 25):

- **Storage** (\`docs/STORAGE-LSM.md\`): a TigerBeetle-style forest of LSM trees with **values inline**.
  - 4 KiB data blocks, front-coded per-table indexes and bloom filters (10-12 bits/key) pinned in memory, so **a cold key costs ~1 SSD read at any size**.
  - Tiered L0 because hashed keys span the key space; growth 8; dynamic level sizing; families \`accounts\`, \`storage\` (owner ‖ slot), \`trie_acct\`, \`trie_stor\` (owner ‖ path) sharing blocks per account.
  - Its own WAL log store. A model of 391M keys / 48 GiB for 10 GiB bloat.
- **Pipeline** (\`docs/PERF.md:6-70\`):
  - signatures recovered in parallel chunks;
  - **hints**: sender-pool workers read the expiring-nonce, recipient balance and receive-policy slots ahead, and pass the slot-key hash so the executor does not re-hash;
  - io_uring per reading thread (≤256 reads per submit) and trie paths walked level by level in batches;
  - a cross-block trie node cache that stores hashes, plus a flat hot cache;
  - **root-ahead windows** every 8,192 changed slots on a fixed root pool, and 16-subtree parallel updates;
  - AVX-512 Keccak ×8;
  - kept blocks (executed once, finalized without re-execution), a background persister with queue depth 4;
  - JIT (+8.8%), huge pages (−13% block time), and draft blocks filled before the voter asks.
- **Results** (\`docs/RESULTS.md:11-45\`): tip20 at 50k offered, 5 cores per validator, multi-validator e2e:
  - 100 GiB: zempo 20,866-21,014 tx/s against the reference's 19,478-19,846 (**1.06-1.08x**);
  - 10 GiB: 20,531-20,767 against 19,465-19,917 (1.03-1.07x).
- **Lesson**: a better store plus hints gets parity with reth, not 4x. Its ideas worth taking:
  - static slot hints for tip20 (sender, recipient, nonce slots) prefetched with batched io_uring instead of speculative execution;
  - hash-once key passing;
  - batched level-wise trie reads;
  - an LSM/flat store where a cold key is one read.

**mojempo** (Mojo, ~11.2k TPS on AWS with 9 validators per tempolang docs/PERF.md "Borrowed ideas"), **ocampo** (OxCaml diverse client): both exist (private). Neither is faster than reth on this load per the docs I read.

**Hydro**:

- No tempoxyz repo. It is **hydro-project/hydro**, the Rust distributed-dataflow framework from Berkeley. tempolang already cites it in docs/PERF.md:335-350, docs/PROPERTIES.md:312-330 and docs/TYPESTATE.md:184-200.
- The idea that applies is the SIGMOD'24 paper "Optimizing Distributed Protocols with Query Rewrites" (decoupling and partitioning, 2-5x on Paxos/2PC): **find the bottleneck stage; partition it by key if it has no cross-key order, otherwise decouple it onto its own cores.**
- Mapped to a 100k design:
  - **partition intake and admission by sender** (no cross-sender order);
  - **partition state-root work by top trie nibble or by storage trie**;
  - **partition execution by sender or account**, with commutative deltas for the hot fee and collected-fee slots and the ring pointer assigned per position, as tempolang's delta windows already do;
  - **decouple** persistence and proof/IO onto their own cores;
  - keep only an order-defining commit (≤10 µs/tx) serial.
- tempolang's PERF.md row 13 (sender-sharded pool, "Hydro partitioning") is exactly this.

---

## 8. Commands used

\`\`\`
gh repo clone tempoxyz/tempo ~/src/tempo && git -C ~/src/tempo checkout 697ea978
git -C ~/src/tempo show 697ea978:Cargo.toml | grep reth-engine-tree      # rev 31d05e14...
mkdir ~/src/reth && cd ~/src/reth && git init && git remote add origin https://github.com/paradigmxyz/reth \
  && git fetch --depth 1 origin 31d05e14329ec25e0d559f901502c959aa04ddd8 && git checkout FETCH_HEAD   # version 2.11.0
git ls-remote --tags https://github.com/paradigmxyz/reth   # no v1.19.0; newest v2.11.0
gh repo list tempoxyz --limit 400 | grep -i -E 'zempo|ocampo|mojempo|hydro'
gh repo clone tempoxyz/zempo ~/src/zempo -- --depth 1
\`\`\`
