# xe intake, admission and block pipeline (B2, design v1, 2026-11-28)

Status: design, being built. Part of xe, the in-memory execution engine (docs/EXEC_ENGINE.md). This note
covers everything around execution: the HTTP request to a decoded record, admission, selection, block
assembly, roots and seal off the serial path, finalization and pool maintenance, and the `STATE_FILES=xe`
node mode. The kernel that executes a block (B1) and the interfaces and sessions (B3, src-tl/xe/xe_sess.tl,
docs/engine/xe_state_iface.md) are specified elsewhere; this note fixes the record they consume.

## 1. What today's node does per transaction

From the code (main 61f3d50d, the in-memory node, one validator) a txgen tip20 transaction goes through:

| Work | Times per tx today | Where |
|---|---|---|
| JSON parse | 2 | front worker staging, then its answer phase parses again |
| RLP decode of the tx | 5 or more, plus one per warm worker, plus 2 whole-block decodes in the mempool process | front worker, pl_admit, the rcw one-tx block, pr_build's vt_decode, pr_seal's vt_decode, rpc_after_block |
| whole-block RLP encode | 2 (more on retries) | pr_build, pr_seal |
| signing payload encode + keccak | encode 2, keccak 3 | fw_sender, af_wpre, rcw_cls |
| replay hash, seen slot | 3 each | af_wfin, rcw_cls (pr_cls_nonce), hd_ftk_block |
| sig_parse | 7 or more | |
| state checks (seen, fee token, balance) | 3 | af_admit, pr_try, execution |
| raw-byte copies | ~12 | worker ring, pl_buf, pool, ready ring, pla_ring, spv_sb, mp_raw, rcw job, pr_buf, the child's shared map, block store, rs record |
| per-block O(pool) scans | 1-2 | rpool_on_block over all 131,072 slots |

Measured stage costs (docs/engine/microbench.md sections 6-7; hosted Hand unless marked): HTTP head 1.0 us,
JSON 1.3, hex 1.6, tx hash 0.43, decode 0.6, signing hash 1.3, replay hash 0.65, answer 0.6, so ~7.5 us of
byte loops; batched recovery 7.1 us on the bench box (8-lane IFMA, batch 256); syscalls ~2.5 us per request.
Then admission (the af_admit fast path) ~2.4 us serial in the mempool process, then the consensus side
classifies, selects, encodes, decodes and seals again. ENGINE.md section 4 puts intake plus admission at ~60 us
of node CPU per tx; the target is ~8-10.

## 1a. The in-memory node under load, by process (bench box, 2026-11-28)

m4-metal-large (EPYC 9254, 4.06 GHz all-core on CPUs 0-7, performance governor), main 8e72567f,
`STATE_FILES=full` bundle (scripts/harness/pack.sh), scripts/storage/load.sh tempolang@mem on bloat1gf,
CPUS=0-7, MEM_CAP=24G, COLD=1, cold phase 60 s, txgen tip20 at 150k offered (TXGEN_PIPES=4,
TXGEN_CPUS=8-23,32-47, `--max-pending 0`), N=3 per arm; CPU per process from scripts/engine/loadprof/psamp.py
over the busy blocks (breakdown.py), per included transaction. Arm M is the binary's defaults
(TL_RPC_HOLD=32768, TL_POOL_PENDING=50000); arm H raises them to disk3's front defaults (110000 / 120000).

| Run arm | Included tx/s (runs) | Median | tx/block | Block p50 / p99 |
|---|---|---|---|---|
| M | 27,837 / 26,197 / 26,451 | 26,451 | ~8,300 | 308-312 / 428-433 ms |
| H | 31,767 / 31,602 / 31,680 | 31,680 | ~10,650 | 346-347 / 428 ms |

In M the RPC hold is set ~35 of the 60 s and the pool runs dry every fourth block (the serial thread is
busy 78-82%); in H the serial thread is busy 96%, so ~31.7k is the in-memory node's ceiling here, and the
pool refuses ~1.79M sends a phase ("txpool is full"), all of which the front workers still parse.

| Process (role) | M: us/tx | M: cores | H: us/tx | H: cores |
|---|---|---|---|---|
| validator thread (consensus, select, execute, root, seal, finalize) | 28.3-28.4 (sys 2.0) | 0.78-0.81 | 29.2-29.4 | 0.95-0.96 |
| front workers, 2 (node/rpc_fw.tl) | 40.2-41.2 (each user ~13.7, sys ~6.7) | 0.56-0.58 each | 53.1-53.6 (incl. ~0.9 refused sends per included tx) | 0.86-0.87 each |
| mempool process (node/spv.tl) | 9.44-9.50 | 0.26-0.27 | 11.4-11.5 | 0.37 |
| validator's recovery workers, 2 (rcw) | 7.2-7.5 | 0.10 each | 7.8-8.0 | 0.13 each |
| mempool's recovery workers, 2 | ~0.8 | 0.01 each | ~0.8 | 0.01 each |
| **intake + admission (all but the validator thread)** | **~58** | | **~73** | |
| **node total** | **86.0-87.2** | **2.39-2.47** | **102.4-103.3** | **3.34-3.35** |

The validator thread per included tx (P and F lines, M): execution less the root 10.1, state root 10.5 (keccak
and store/mpt_mem.tl), selection 1.6 (classification 0.45, lane merge 0.75), seal 1.2, finalize 1.6, broadcast
0.6, cadence wait 6.5-7.6 (H: 1.8). Where intake's time goes (perf without callchains, 499 Hz, 30 s of the
busy phase; shares of each process's samples):

- Front workers, M: kernel 32.5% (recvfrom/sendto/epoll: a third of their CPU is system time), generated code
  22.4% (8-lane recovery and keccak), fw_hline 12% plus fw_hold 8.3% (the RPC hold's loop re-reading held
  connections), fw_parse 6%, rq_hex 3.2%, JSON scanning (rq_skip_i, rq_get_i, rq_str_end_i) ~4.4%. H (no hold):
  kernel 37%, generated code 33%, rq_hex 4.9%, JSON ~6.5%.
- Mempool process, M: kernel 18.8%, st_ps (the state's probe) 16.9%, generated code 10.6%, decode
  (dec_struct, dec_field, dec_listof, rlp_hdr) ~12%, pool (pl_afirst, pl_fields, pl_put) ~7%,
  rpc_after_block 2.1%, enc_field 1.7%.
- Validator's recovery workers: generated code 44-49% (they recover again what the front worker recovered,
  on the fallback path), encoders ~15% (re-encoding the signing payload), decode 5-6%.

Intake's stages on the same box (scripts/engine/decode_bench.sh CPU=0 SYS=1 and admit_bench.sh CPU=0,
N=20000 / 40000, RUNS=7, 3 rounds; tempolang 8e72567f; best ns/tx, rounds within 1%):

| Stage (node code) | ns/tx |
|---|---|
| HTTP head / JSON parse / hex (514 digits) | 713 / 852 / 1,120 |
| tx hash (keccak) / RLP decode / signing hash (re-encode + keccak) / replay hash | 385 / 345 / 884 / 488 |
| answer | 401 |
| sender recovery: scalar / batched 8 / 64 / 256 | 29,190 / 7,863 / 7,396 / 7,340 |
| one request through the front worker's code, batch 256 (pipeline_b256) | 13,495 |
| syscalls per request over TCP loopback (est.) | 10,242 |
| admission in the mempool process, the worker's precompute used (vr_fr_one: ring_pre) / not used | 1,791 / 3,802 |
| admission with scalar recovery (pl_admit, a tx with no worker) | 33,560 |

So userspace intake today is ~12.5 us/tx in the front worker (5.2 of byte loops and hashes, 7.3 of recovery)
plus ~1.8 in admission, before the consensus side classifies and decodes again; the 10 us userspace target is
byte loops 5.2 -> 1.5, hashes 1.8 -> 0.35 (8-way), admission 1.8 -> 0.5, recovery 7.3 (GLV, wNAF and big G
tables already; the crypto's to cut further).

What it says for xe: intake and admission are two thirds of the node's CPU (58 of 87 us/tx at the defaults)
and the largest single item is the front workers' 40 us/tx, of which ~13 us is system time and ~9 us
recovery. The 10 us target needs (1) far fewer syscalls per request (txgen sends one transaction per POST:
read many requests per recvfrom, answer them with one send per connection per loop), (2) one recovery per
transaction, never again on the consensus side, (3) no hold loop (admission answers "full" at once, from a
counter), and (4) no decode, state probe or pool scan in a second process.

## 2. Design

```mermaid
flowchart LR
  C[txgen connections] --> F[front workers: HTTP, JSON, hex, RLP once, 4 keccaks 8-way, batched ecrecover]
  F -- XR records + raw bytes, SPSC per worker --> A[admission: dedup by replay hash, seen, fee, balance vs committed columns]
  A -- pool slot refs, SPSC --> L[leader: pop refs, hand the block to the kernel]
  L --> K[kernel shards: phase A debits, phase B credits]
  K -- per-tx status, gas, write set --> L
  L -- refs + results --> S[sealer: tx root, receipts root, bloom, header, block bytes]
  K -- write sets --> R[r3 root workers]
  R -- state root --> S
  S -- sealed block --> L
  L -- included refs per finalized block --> A
```

Every stage is a long-lived process pinned to its core, forked once at startup after every shared table is
mapped (MAP_HUGETLB where the host has reserved huge pages, else 4 KiB pages with MADV_HUGEPAGE and
MADV_POPULATE_WRITE): no page fault, allocation or decode on the hot path. Processes hand work over in batches
of 64-256 records through SPSC rings with one writer per word, and sleep on a futex only when idle.

### 2.1 The decoded record (XR), 256 bytes

Every transaction is decoded, hashed and recovered once, by a front worker, into one fixed-size record.
Nothing downstream decodes or hashes it again; the block body is assembled from the kept raw bytes.

Line 0 holds everything the kernel's hot loop reads (B1), so a transaction costs it one line, plus the seen
slot's line for the nonce insert; admission prefetches it into the executing core's L2 ahead.

| Line | Off | Size | Field | Written by |
|---|---|---|---|---|
| 0 | 0 | 4 | sender_idx: the account index (xe's address -> u32 table, xi_find_many), or 0xFFFFFFFF | A |
| 0 | 4 | 4 | recip_idx: the recipient's account index, or 0xFFFFFFFF | A |
| 0 | 8 | 2 | token_col: the hot TIP-20's balance column, or 0xFFFF (the general tier) | A |
| 0 | 10 | 2 | fee_col: the fee token's column | A |
| 0 | 12 | 4 | flags: bit 0 hot shape, bit 1 sender recovered, bit 2 admitted; bits 4-7 the hot kind (1 transfer, 2 transferWithMemo); bits 8-15 the refusal code; bits 16-27 the calldata's offset in the raw bytes (a memo is the 32 bytes at raw + offset + 68, read only by the sealer for its event) | F, A |
| 0 | 16 | 8 | gas_limit | F |
| 0 | 24 | 8 | valid_before | F |
| 0 | 32 | 8 | max_fee_per_gas (the hot shape requires < 2^64) | F |
| 0 | 40 | 8 | max_priority_fee_per_gas (< 2^64) | F |
| 0 | 48 | 16 | amount, u128 little-endian (the hot shape requires < 2^128) | F |
| 1 | 64 | 8 | pos: the producer's ring position (arrival order within its producer) | F |
| 1 | 72 | 4 | raw_len: the tx's EIP-2718 bytes | F |
| 1 | 76 | 4 | intrinsic gas | F |
| 1 | 80 | 8 | raw_ref: the raw bytes' offset in the record's raw arena | F |
| 1 | 88 | 8 | valid_after | F |
| 1 | 96 | 32 | tx hash: keccak(raw) | F |
| 2 | 128 | 32 | replay hash: keccak(signing payload ‖ sender) (T1B+) | F |
| 2 | 160 | 32 | seen slot: keccak(pad32(replay) ‖ pad32(1)), the NonceManager storage key | F |
| 3 | 192 | 20 | sender | F |
| 3 | 212 | 20 | recipient (calldata word 1) | F |
| 3 | 232 | 20 | token: the call's target | F |
| 3 | 252 | 4 | seen_kid: the seen key's id in xe's key table (xk_intern), so the kernel and the write-set emitter never probe the index; without XR_F_HOT (the general tier), XR_FP_SLOT: the record's footprint slot in region XM_R_FP or XR_FP_NONE (xe_adm_fps, [xe_state_iface.md](xe_state_iface.md) "Footprints") | L; admission |

The kernel (B1: xe_par_block / xe_ser_block) takes a block as a u32 ref array into admission's pool slab
(the record at base + 256 x ref) and writes a parallel result array, an 8-byte cell per tx: status (low 8 bits) | gas_used << 8
(xe_kern.tl xe_batch, xe_par.tl; the fee charged follows from it: xe_res_fee). Accounts get their index from admission, the index's one writer (xi_insert: the key first,
the index word last; insert-only within an epoch, so readers on other cores are safe); a new index's
cells are filled by the leader from the cold tier before its first block, and a tx whose cells are not
filled yet runs the general tier. Admission's reads of committed balances and the seen table race the
kernel's writers and are advisory: the kernel checks everything again.

The hot shape is the intersection of af_shape's (node/adm_fast.tl) and hd_ft_admit's (node/handler_ft.tl):
a 0x76 transaction with the chain's id, one call to a TIP-20 address with either transfer's calldata (68
bytes, 0xa9059cbb) or transferWithMemo's (100 bytes, 0x95777d59: 55.5% of the public mix; the state change is
a transfer's, the memo only reaches the event), value 0, no access list, no authorization list, no key authorization, no fee payer, fee
token pathUSD, nonce key 2^256-1 (expiring), a plain secp256k1 signature, and fees and amount within the
widths above. A transaction outside it keeps flags bit 0 clear and runs the general tier (today's exec path).

### 2.2 Stages

1. **Front workers (F, k processes; k = 2-3 at 100k).** One epoll loop each over many keep-alive
   connections, every ready connection read once per loop. Per request: a fixed-shape fast path for
   eth_sendRawTransaction (Content-Length and the body's `"params":["0x` found by one scan each, the hex
   decoded 8 digits per step), the RLP decoded once straight into the record (no codec pool), the signing
   payload sliced from the raw bytes (hd_ftp_sigpay's method, not re-encoded), the four keccaks (tx hash,
   signing hash, replay hash, seen slot) 8-way with keccak256_many over the loop's batch, ecrecover batched
   (srq_*, 8-lane IFMA, up to 256), and the answer written without a JSON parse. Anything else (other
   methods, batches, WebSocket) goes to the existing path with its connection (rwp_sendfd), as today.
2. **Admission (A, one process; sharded by sender only if one is not enough).** Consumes the workers' rings
   in batches: dedup by replay hash in a pending table (pre-faulted open addressing), the seen check against
   xe's committed seen table, the fee check against the head's facts (af_facts' per-head values), and the
   conservative balance check against xe's committed balance column less the sender's pending debits in
   this pool. Admitted records are copied once (256 B + raw) into A's pool slab; the worker's ring entry is
   answered and freed at once. A publishes a slot ref (u32) per admitted tx into its ready ring.
3. **Leader (L).** Selection is a ring pop: L takes refs in order up to the block's cap and passes the block
   (a ref list) to the kernel; it never reads a raw byte. Execution is the kernel's (until it lands, today's
   exec path behind the same interface, so nothing waits on it). A tx the kernel defers (it failed the
   conservative debit check) goes back to the head of the ready queue for the next block.
4. **Sealer (S).** From the block's refs and the kernel's per-tx results (status, gas used, the shape's
   logs): the tx root over the kept raw bytes, the receipts (cumulative gas a prefix sum), the receipts root,
   the bloom (an OR), the header with r3's state root, and the block bytes (the raw bytes under one list
   header). The tx root and the receipts' encodings run while the block executes; only the receipts root
   waits for the last result. Keccak 8-way throughout.
5. **Finalize.** L posts each finalized block's ref list to A (one u32 per tx); A frees those slots and
   their pending-table entries: O(block), no scan of the pool, no decode, no hash.

### 2.3 Budgets (us of CPU per tx, bench box)

| Stage | Today | xe target | Serial? |
|---|---|---|---|
| F: HTTP, JSON, hex, decode, answer | ~3.5 (box est. from the Hand's 7.5) | 1.5 | no |
| F: 4 keccaks | ~1.4 | 0.35 (8-way) | no |
| F: recovery | 7.1 | 7.1 | no |
| F: syscalls | ~2.5 | 1.0 (more requests per read, one send per loop per connection) | no |
| A: admission | ~2.4 serial, plus the mempool's per-block scans | 0.5 | per process |
| L: selection | ~8 (s=; the lane merge 6.4 of it) | 0.3 | yes |
| S: roots, receipts, seal | ~2-7.5 | 1.5 | no |
| L: finalize and pool | ~5 | 0.2 | yes |
| **Intake + admission** | **~60** | **~10** | |

Each stage's function carries an `@budget` line with its target and a ratchet from the first box measurement.

## 3. Node mode

`STATE_FILES=xe` builds the validator with the full (in-memory) state files plus the xe files listed in
src-tl/xe/xe.files (in link order), and xe's glue (the files there named `*_glue.tl`, src-tl/xe/xe_glue.tl)
in place of node/val_glue_prop.tl (scripts/node-devnet/build-validator.sh, node/sources.sh `XE_GLUE`); the
full and disk3 builds are unchanged byte for byte. The offline builder bench gets the same mode
(`XE_PIPE=1 scripts/node-build/bench.sh`: STATE_FILES=xe with drivers/node_build_xe.tl).

### 3.1 Pipeline v0: the node proposing through xe's dataflow

A lone validator (`vd_n <= 1`) proposes every block through xe's pipeline (src-tl/xe/xe_pipe.tl
`xg_propose`, the session `XeBlock`); more validators keep the old path (node/propose.tl
vt_node_propose) only with `TL_XE_MULTI=0`, as does a block whose execution fails whole (its transactions
back in xe's queue). By default (`TL_XE_MULTI` on since Nov 30) every validator of a network proposes through
xe when it leads (no speculative child) and verifies the others' blocks through the generic import (voter.tl
vt_node_verify, every root checked; with `TL_XE_VERIFY=1` their leading hot run on xe's kernel,
docs/engine/xe_x3.md); xe's
selection frees refs whose mempool entry a finalized block took (`stale=` on the XP line) and keeps back
those an unfinalized ancestor holds (`held=`, node/pr_held.tl mh_held), and each finalized digest frees our
sealed block of that digest wherever the tip is (`xe_fin_note` from voter.tl, `fnote=`). TL_XE=3's cache is
dropped at a proposal whose parent is a peer's block (x3_drop) unless `TL_XE_VERIFY=1` kept it across that
block. tests/xe/multi.sh runs four such validators (OFF=1: `TL_XE_MULTI=0`).
The stages are the seams the later lanes plug into:

| Stage | Function (seam) | v0 | Replaced by |
|---|---|---|---|
| Source | `xe_src_pop(max, out)`, `xe_src_requeue(ref)` (head), `xe_src_retry(ref)` (tail, dropped after XSV_TRIES), `xe_src_drop(ref)`, `xe_src_fin(refs, n)`, `xe_src_rec(ref)` (XR at base + 256 ref), `xe_src_raw(ref, n)` (raw cell at raw base + 4096 ref) (xe_src.tl) | `xe_src_v0_feed`: at each proposal, the consensus process's mempool arrivals since the last one (the ring after spv_take's mp_add) copied into an XR (hash, sender from the sender cache, gas limit, length) and a raw cell, ref queued; over 4 KiB stays in the mempool | ADMIT's admission (xe_adm.tl) behind the same names |
| Select | `xe_sel_take` -> XeSelected | refs popped in arrival order up to the cap: build deadline over the measured ns/tx (pr_select's), gas limits up to 16 blocks, the byte budget | the same (a ring pop) |
| Execute | `xe_exec_run` -> XeExecuted (`xpp_exec_once`) | the block assembled from the raw cells in ref order, senders as hints from the records, today's build-mode imp_execute; failed txs retried at the queue's tail (the block executed again without them, as pr_end), cut ones back at its head; per-tx result {status, gas used} in `xpp_res` | SCHED's xe_ser_block / xe_par_block for XR_F_HOT records at the marked switch point; the general tier stays here. TL_XE=3: the leading hot segment on the kernel over the records, written into the state at the import's start, the rest here (docs/engine/xe_x3.md) |
| Seal | `xe_seal_block` -> XeSealed | tx root over the raw cells (xe_seal.tl's ordered trie, xsl_root), receipts root, bloom and gas from the execution, header and block bytes written once (no decode), digest = keccak of the header item; then pr_seal's steps: mp_hx hashes (`xe_seal_keep`), vt_node_keep, ovl_seal, vt_rx_save, vt_mark_ok; the block's parent record from its header (vt_ad_built) and the rewind to the tip by its kept record (vt_rewind_rec), so neither the seal nor the block's finalization decodes a block | ROOTS' sealer core |
| Finalize | `xe_fin_keep` (end of XeBlock), `xe_fin_poll` at the next proposal | the finalized tip's chain of our blocks: refs freed (`xe_src_fin`); blocks on no path to the new parent: refs back to the queue's head | TPC's rings to admission |

The P line keeps its fields (t=, b=, s=, x=, root_us, seal_us; cls_us is the feed's us, merge_us the
selection's, lres_us the finalization poll's) and each xe proposal adds, before it, an XP line:
`XP <view> <number> n= sel_us= exe_us= seal_us= fin_us= feed_us= fed= hint= rounds= struck= cut= freed= back=
ready= live= slow= old=` (xe_glue.tl). The @budget lines on xe_sel_take (0.3 us/tx, P.merge_us), xe_seal_block
(1.5, P.seal_us), xe_fin_poll (0.2, P.lres_us) and the glue carry generous ratchets until the first box run;
scripts/engine/budget.py counts an xe log's P records by their XP lines.

Tests: tests/node/xe_pipe/run.sh (the offline builder as the default node and as xe: the same chain byte
for byte where the selection is arrival order, every xe chain imported by the full validator with every
root checked; decoy, extra data, txgen's 0x76 shape, a mixed load), and tests/node/pipe_devnet with
`VAL_STATE=xe` (a lone xe validator under consensus, its chain verified by the full node and followed by a
full follower).

### 3.2 Bundle for the bench

```
STATE_FILES=xe sh scripts/harness/pack.sh ~/rsb/tl-xe          # or: ... pack.sh OUT <xe validator ELF>
export TL_FRONT_MEM=~/rsb/tl-xe TL_DATADIR_V1=0 CPUS=0-7 MEM_CAP=24G COLD=1 PHASES=cold
DURATION=60 TPS=150000 TXGEN_PIPES=4 sh scripts/storage/run.sh bloat1gf load tempolang@mem
```

An xe bundle carries no bin/DATADIR_V2, so the front (scripts/harness/tempo) and tl-datadir run it as the
in-memory node (v0 datadirs), exactly as a STATE_FILES=full bundle; nothing else in scripts/storage needs to
know it is xe. Its log's XP lines give xe's stages per block.

## 4. Measurement

- Offline intake bench (scripts/engine/xe_intake_bench.sh): txgen's tip20 bytes as HTTP requests through
  the F stage, then F+A, ns/tx per stage, N=3 on the box.
- X-M3: `STATE_FILES=xe` under scripts/storage/load.sh, bloat1gf, CPUS=0-7, 150k offered (TXGEN_PIPES=4,
  `--max-pending 0`), N=3 interleaved against the current in-memory node and Rust tempo: landed tx/s, node
  CPU us/tx by process (scripts/engine/loadprof/psamp.py), block time p50/p99.


## 5. Admission (built: src-tl/xe/xe_adm.tl)

Admission is in-process and ring-free: it takes batches of XR records and gives back u32 slot refs, so
whatever moves records between processes (rings, threads) wraps it. One caller (a process or a thread) calls
all of it; nothing in it allocates, faults a page or walks the pool after `xe_adm_init`.

| Function | Contract |
|---|---|
| `xe_adm_init(mem, memn, cap)` | once: the pool of cap slots (chosen at startup, below) lives in the caller's memn bytes, cap * XAD_SLOTB of them (shared memory when the kernel or sealer reads it from another process): cap records of 256 B, then 512 raw bytes per slot; faults in admission's own tables |
| `xe_adm_head(now, base_fee, gas_cap)` | the head's facts; before the first call every record is refused `XAD_R_HEAD` |
| `xe_adm_batch(recs, n, raw, rawn, out)` | n contiguous XR records at recs (each one's raw bytes at raw + raw_ref, within rawn); writes each verdict into its record's flags (bit 2 admitted, bits 8-15 a refusal code) and the admitted refs, in arrival order, to out (u32 each) and to the ready queue; returns how many were admitted. `xe_adm_one(r, raw, rawn)` is one record |
| `xe_adm_pop(out, max)` | up to max refs (u32 each): requeued ones first, in the order requeued, then arrival order |
| `xe_adm_requeue(ref)` | a popped ref the kernel deferred: popped again before anything else |
| `xe_adm_drop(ref)` | a popped ref struck from a block (invalid at execution): leaves the pool without inclusion, as `xe_adm_fin` of one |
| `xe_adm_fin(refs, n)` | refs leaving the pool (a finalized block's, or dropped): frees each slot, its pending cell and its share of the sender's pending debit, O(n); refs not pooled are skipped |
| `xe_adm_rec(ref)`, `xe_adm_raw(ref)` | a pooled record (its raw_ref is the raw bytes' offset in the pool's memory: 2^25 + 512 ref) and its raw bytes |

Per record, in this order (the first that fails is the refusal code): `XAD_R_SHAPE` 1 (flags lack the hot
shape or the recovered sender, or the raw bytes exceed 512 or lie outside the batch's), `XAD_R_DUP` 2 (the
replay hash is pending: the pending table, 2^19 cells of key and ref, linear probing, removal by backward
shift, a match confirmed on all 32 bytes against the pooled record), `XAD_R_HEAD` 13, `XAD_R_EARLY` 3
(now < valid_after), `XAD_R_EXPIRED` 4 (valid_before <= now), `XAD_R_WINDOW` 5 (valid_before - now > 300 s),
`XAD_R_GAS` 6 (gas limit below the record's intrinsic gas, or over the head's cap), `XAD_R_FEE` 7 (max fee per
gas below the base fee), `XAD_R_SEEN` 8 (the committed seen[replay hash] is above now), `XAD_R_ACCT` 12 (the sender's account refused: code, or unreadable), `XAD_R_BAL` 9 (the
committed pathUSD balance is below the sender's pending debits in this pool plus this transaction's
ceil(gas limit x max fee per gas / 10^12), as node/handler.tl hd_spend, plus the amount when the transfer's
token is pathUSD; 128-bit throughout), `XAD_R_FULL` 10 (no free slot, or a 16-cell probe run with no free cell, counted). The per-sender pending debits are a
second table (2^19 cells of sender index, count and a u128), keyed by the account index. Admission fills the
pooled record's sender and recipient indexes and its token and fee columns. A transaction whose sender or
recipient has no account index (`xe_adm_idx` answers XAI_SLOW or XR_NOIDX) is admitted as the general tier, not
refused: XR_F_HOT and the hot kind cleared, both columns XR_NOCOL, the missing index XR_NOIDX; a sender with no
index has its pending debits keyed by a 32-bit fold of its address (xad_dkey: senders whose folds agree share one,
conservative), and the node's balance read skips the per-head cache for it. (`XAD_R_IDX` 11 is no longer used.) The
checks find the sender's index (xai_find): a sender with none yet is checked with XR_NOIDX (its balance read by address)
and inserted only once its transaction passed every check and its committed balance is above 0, and a recipient is
inserted only for a sender with an index, so refused or unfunded senders never take an index (an index is never freed,
and the index holds TL_XE_ACCTS accounts). A transaction whose token's transfer
policy is not ALLOW_ALL (`xe_adm_hot` 0, asked once per token per head) is admitted as the general tier: XR_F_HOT
cleared and no token column, not refused.

Token columns are the kernel's token ids (xe_kern.tl: balance column t, XM_CFG + 8t, XM_COLL + 16t, below
XE_NTOK = 4; a column at or past it, XR_NOCOL included, is XE_SLOW there). The kernel keeps no token address
table of its own (the offline builder's xe_idx.tl xi_tokid numbers tokens for its own gather, first sight, and
never reads admission's columns), so in the node admission's table is the numbering: `xe_adm_tcol` (xe_adm.tl,
the node's `xe_adm_col`) gives pathUSD 0 and AlphaUSD (0x20c0..01) 1 from xe_adm_init, the next two distinct
hot tokens admission admits 2 and 3 (first come, fixed for the pool's life), and every later token XR_NOCOL, at
most four compares a transaction. A hot token with no column (or a fee column past XE_NTOK) is admitted as the
general tier, like a policy token. fee_col is pathUSD's, 0: the hot shape's fee token is pathUSD (xe_fe.tl).
Whoever loads the kernel's columns in the node (B1) takes the token of each column from this table, which
lives in admission's process.

Seams, link-time functions the build defines (a test driver defines its own). In the node,
`xe_adm_plan()` (before xm_open) puts the pool in xe_mem.tl's region XM_R_RECS and `xe_adm_open()` (after)
calls `xe_adm_init` over it.

| Seam | Now (src-tl/xe/xe_seam_node.tl, stubs) | Later |
|---|---|---|
| `xe_adm_seen(slot32) -> u64` | the node's state: tp_if_sload of the NonceManager seen slot (as adm_fast.tl af_admit) | B1's committed seen table |
| `xe_adm_bal(sender20, idx, out16) -> code` | tp_if_account (no code) and tp_if_sload of pathUSD balances[sender] | B1's committed balance column |
| `xe_adm_idx(addr20) -> u32` | src-tl/xe/xe_aix.tl's xai_insert (admission is the index's one writer); an answer at or above XAD_NOIX (XAI_SLOW: the address is in the index's stash; XR_NOIDX: the index is full) has no index | xai_insert_many over the batch |
| `xe_adm_col(token20) -> u16` | admission's token table, xe_adm_tcol (pathUSD 0, AlphaUSD 1, two more first come, else XR_NOCOL) | the same numbering, read by B1 to load its balance columns |
| `xe_adm_hot(token20) -> 0 or 1` | the token's transfer policy is ALLOW_ALL (the TIP-403 registry's binding, else the token's slot 7, as af_facts reads pathUSD's) | the kernel's committed policy state |

Committed reads race the kernel and are advisory (the kernel checks again); a debit committed but not yet
finalized counts twice, which only refuses more.

Tests: src-tl/tests/xe_adm.run (GROUP=drivers) runs src-tl/drivers/xe_adm_test.tl, random streams of 20,000
to 50,000 transactions (duplicates of pending and finalized ones, replay hashes sharing their first 8 bytes,
every refusal) against a reference model of the pending set, debits, balances and seen values: every verdict,
the refs xe_adm_batch returns, the pop order with requeues, each pooled record and its raw bytes, the pool's
count and every sender's debit after each round, and both tables empty and probe-reachable at the end; one
run fills the pool to its cap (2^18 by default, and a run at 150,001) and drains it. tests/xe/adm.sh (GROUP=xe) checks that six mutants (no backward
shift, a 301 s window, no debit release, a wrong ready order, policy tokens kept hot, a floor fee) fail it, and runs the bench driver.

Bench: scripts/engine/xe_adm_bench.sh (src-tl/drivers/xe_adm_bench.tl): txgen's tip20 shape from K senders,
each batch through xe_adm_batch, every admitted ref popped, and the oldest finalized in blocks once POOL are
pooled; wall ns per transaction, median of the runs. Targets (bench box): xe_adm_batch 0.5 us, pop and fin
0.1 us each.

Static instruction budgets (`@insns`, tl0c/cost.tl; 2026-11-29): every per-transaction function of xe_adm.tl,
xe_seam_node.tl and xe_rec.tl whose bound is proven carries it as its budget (a ratchet that only goes down), the
largest over the builds that link it; nothing is priced on trust (no `@cost`). The pending and debit tables
(2^19 cells each, load <= 1/4) probe at most XAD_PCAP = 16 cells from a key's home, and every key lies within 16
of its home (an insert takes only such a cell; a removal's backward shift only moves keys toward their homes). A
probe run of 16 cells with no free cell is refused as a full pool (XAD_R_FULL, counted: `xe_adm_count(16)`); a
backward shift walks at most XAD_SCAP = 16 cells, else leaves a tombstone (counted: `xe_adm_count(17)`) that
probes pass over and inserts reuse. With keccak replay hashes at load <= 1/4 neither happens in practice
(simulated: no displacement of 12 or more over 2^17 inserts into 2^19 cells; the homes in use are the power of two at least 4 * cap, so the load stays at most 1/4); the property test's full run,
whose replay hashes come in pairs sharing their first word (so pairs share a home), sees two such refusals,
which its model takes back, and its lowered-caps run (`xe_adm_test_cap`, src-tl/tests/xe_adm.run) forces both
paths. Bounds now: xad_pfind 1,239, xad_pdel 1,454, xad_dfind 431, xad_dsub 1,794, xad_free 3,329 (target 200
for fin; the static bound is 16-cell probes and 16-cell shifts, the expected walk a cell or two; 17 of it the
footprint slot's release), xe_adm_fin 38 + 3,353 n, xad_pop1 23 plus its u32 store 30, xe_adm_pop 23 + 56 max (target 60 a ref), xe_adm_idx 806,
xe_adm_col 113 (xe_adm_tcol: at most four compares), xad_fee 542, xad_copy's 512-byte worst case 1,640. In the
node the seams' state reads (tp_if_sload, tp_if_account and keccak256, through the JIT's call2) have no static
bound, so xe_adm_seen, xsn_bal_read, xe_adm_bal and xe_adm_hot, and admission's xad_hotq, xe_adm_one and
xe_adm_batch that call them, carry no budget until B1's committed columns replace those reads. In the
node, the balance is cached per head by sender index (xe_seam_node.tl xsn_bc, 2^16 cells, as adm_fast.tl's
af_sc): a sender's later transactions in a head cost one line instead of two state reads and a keccak.

Hosted Hand numbers, indicative only (an AMD EPYC 8224P shared with other jobs, so runs vary by 15% or more;
no hugetlb pages there; taskset -c 2, N=1,000,000, medians of 3-5 runs, this change, xe_aix.tl's index with
2^18 cells): K=1,000 senders, POOL=40,000: batch 64: admit 814 ns, pop 8, fin 169; batch 256: admit 680, pop
7, fin 176. POOL=1,000: admit 684, fin 124. K=50,000: admit 861, fin 196. Back to back, replacing the index
seam with a constant-time stand-in took admit from about 840 to 490 ns: the two xai_insert calls (sender
and recipient) cost about 350 ns on the Hand's 4 KiB pages (the bench box measured 19 ns a lookup with
hugetlb pages and prefetching, xe_aix.tl's header). Removing parts one at a time (Hand, an earlier stand-in
index) put 100-140 ns in the raw-bytes copy, about 50 in the pending-table probe and 40 in the fee
division. Next steps toward 0.5 us: xai_insert_many over the batch (its prefetching), and a pass that
touches each record's pending and debit cells ahead of the checks.

## 6. The front end (landed)

src-tl/xe/xe_fe.tl (checked, in xe.files; not wired into node/rpc_fw.tl yet, which comes with admission):

- `xe_fe_plan(k)` before xm_open, then `xe_fe_init_xm(w)` in front worker w: its staging area (256 records,
  signing payloads, per-slot hashes and ids, XFE_STB bytes) as slab w of region XM_R_FE of xe's startup allocator
  (src-tl/xe/xe_mem.tl); `xe_fe_init()` maps a private one instead (the offline driver falls back to it).
  `xe_fe_cfg(chain, gtx, gzero, gfloor, gexp)`: the head's facts the hot shape and the intrinsic gas take.
- `xe_fe_stage(req, n, raw, rcap) -> status` (@must): one request at req[0..n). 0 staged (record
  `xe_fe_rec(xe_fe_count() - 1)`, the request took `xe_fe_used()` bytes, so pipelined requests follow), 1 not mine
  (the existing path takes it, malformed ones included), 2 incomplete, 3 full (batch first). The fast path takes
  "POST / HTTP/1.1" with only content-length, content-type, host, accept, accept-encoding and user-agent headers, a
  JSON object with exactly jsonrpc, id (number, plain string or null), method and params in any order and any
  whitespace, and a canonical 0x76, 0x01, 0x02, 0x04 or legacy transaction of at most 2048 bytes, hex-decoded 16
  digits a step (SWAR validation and packing) straight into the caller's raw arena (raw stays there until the
  batch). One RLP walk fills the record and decides the hot shape (section 2.1 with transferWithMemo too: 68 bytes of
  calldata with 0xa9059cbb, kind XR_K_TRANSFER, or 100 with 0x95777d59, XR_K_MEMO; plus a recipient word with 12
  zero high bytes, and not a TIP-1022 virtual recipient (address bytes 4..14 0xfd: the general tier); flags bits 4-7 hold the kind and bits 16-27 the calldata's offset in the raw bytes, so the memo
  is at raw + offset + 68); the sender's signing payload is sliced from the raw bytes (a fee payer's 0x76 rewrites two items, a
  legacy one appends the EIP-155 chain id).
- `xe_fe_batch()` (`_hash`, `_recover`, `_seen`): tx and signing hashes in one keccak256_many, the senders in one
  batched recovery (srq_*), then replay hashes and seen slots in one keccak256_many each. Sender (flag bit 1) only
  for a direct secp256k1 signature (a 65-byte 0x76 signature, any EIP-1559/2930/7702 or legacy one); replay hash
  and seen slot only for a hot record with its sender; a non-hot record's other fields are 0. pos and raw_ref are
  the caller's.
- `xe_fe_answer(i, d, dn) -> len`: HTTP/1.1 200 with {"jsonrpc":"2.0","id":<id>,"result":"0x<hash>"}, byte for byte
  rpc_one's answer under fw_head's keep-alive head. `xe_fe_recs()` is the staged records as one block (record i at
  256 i), which xe_adm_batch takes in place, with `xe_fe_set_ref(i, pos, raw_ref)` for the caller's two fields;
  `xe_fe_copy(i, d)` copies a record elsewhere; `xe_fe_reset()` frees the batch.

Budgets: 1.5 us/tx for xe_fe_stage + xe_fe_answer and 0.35 for the keccaks are comment lines on the functions (no node
log line measures them yet, docs/engine/budgets.md). Check: tests/xe/fe.sh (GROUP=xe ONLY=xe_fe) runs
drivers/xe_intake.tl MODE 1 over node_load's kinds and mutations (a transfer and transferWithMemo mix among them),
an EIP-155 legacy transfer and the rpc_front
fixture: every record field, flag and answer equals the reference path's (codec decode, recover_sender,
tx_direct_secp, af_shape, af_wfin's replay hash, af_map's seen slot, rpc_one), plus 20 request shapes.

Bench: `N=20000 RUNS=7 CPU=0 sh scripts/engine/xe_intake_bench.sh` (TXGEN=<ndjson> for txgen's bytes; MEMO=55 for the public mix's
transferWithMemo share; CMP=0 skips
decode_bench.sh's comparison; run_box.sh step xe_intake). Hosted Hand, indicative only (AMD EPYC 8224P, shared with
other agents, N=20000, RUNS=5, no pinning; not a bench-box result), ns/tx best:

| Stage | xe front end | Today (decode_bench.sh, same run) |
|---|---|---|
| HTTP head | 409 (fe_head) | 1,824 (http_head) |
| JSON + hex | 1,046 (fe_json_hex) | 5,795 (json 2,757 + hex 3,038) |
| decode | 672 (fe_walk: record, hot shape, signing payload) | 500 (decode) + 1,646 (sighash's re-encode and keccak) |
| answer | 501 | 937 |
| HTTP + JSON + hex + decode + answer | **2,749** (fe_parse: fe_stage 2,239 + fe_answer) | 9,059 |
| four keccaks | **960** (fe_keccak: fe_hash 508 + fe_seen 447) | 3,079 (keccak 650 + sighash 1,646 + replay 783; seen slot not measured) |
| recovery | 11,849 (fe_recover, batch 256) | 11,892 (recover_b256) |
| total | 15,796 (fe_total) | 24,045 (total_b256) |

On the box (about 2x the Hand per decode_bench's earlier runs) that puts parse near the 1.5 us target and the
keccaks near 0.4-0.5 against 0.35: the bench box run is the measurement that counts.

## 7. Intake + admission on the bench box (offline, 2026-11-29)

m4-metal-large FRA (EPYC 9254, 4,057 MHz all-core on CPUs 0-7, performance governor), tempolang 68390ef8,
pinned to CPU 0, tip20 input (node_load kind 8), 3 rounds each, best ns/tx (rounds within 0.3%):
`N=20000 RUNS=7 CPU=0 sh scripts/engine/xe_intake_bench.sh` and `CPU=0 RUNS=5 sh scripts/engine/xe_adm_bench.sh`.

| Stage | xe | today's code (same run) | target |
|---|---|---|---|
| HTTP head | 133 | 639 | |
| JSON + hex | 420 | 2,085 (827 + 1,258) | |
| one RLP walk into XR / decode + signing-payload encode | 247 | 1,233 (346 + 887) | |
| answer | 260 | 414 | |
| **parse: head + JSON + hex + walk + answer** | **1,164** | ~4,400 | 1,500 |
| **four keccaks (tx hash, signing hash, replay, seen), 8-way** | **443** | ~1,690 (385 + sighash's + 415) | 350 |
| recovery, batch 256 (8-lane IFMA) | 7,305 | 7,292 | |
| **front end total per tx** | **8,915** | 13,522 (pipeline_b256) | |
| admission: xe_adm_batch, batch 256 / 64 | **199 / 204** | 1,791 (vr_fr_one, precompute used) | 500 |
| ready-queue pop / finalize | 4 / 40 | rpool_on_block's scans | 100 |

Intake plus admission is **~9.2 us/tx of userspace CPU** (8.9 front end, 0.24 admission and finalize), inside
the 10 us budget, against ~15.3 today in the same two stages (and today then classifies, decodes and hashes
again on the consensus side). Recovery is 80% of it. The admission figure uses the bench's own seams (pending
table, account index, per-sender debits); in the node its seen and balance reads still go through the full
state until the kernel's committed columns are readable (src-tl/xe/xe_seam_node.tl). Not yet measured on the
node: the front workers' syscalls (~10 us/tx of kernel time for the loopback answer, docs/engine/xe_intake.md
section 1a) and the F -> A handoff (~0.1-0.3 us/tx by TPC's ring numbers).

## 7. Intake on the node (STATE_FILES=xe)

src-tl/xe/xe_in.tl wires the front end (section 6) and admission (section 5) into a STATE_FILES=xe validator, so a
hot transaction is decoded, hashed and recovered once and never reaches pl_admit, the spv ready ring, mp_add, the
recovery workers or classification. It runs with TL_XE_SRC=1; without it (the default for now) an xe validator keeps
today's intake and xe's pipeline its v0 feed from the mempool.

```mermaid
flowchart LR
  W[front worker s: xe_fe_stage per request, xe_fe_batch per loop] -- XR records, xq ring s --> A
  W -- raw bytes, xq arena s --> A
  A[consensus process, admission: xin_drain, xe_adm_batch in place, verdict in the record's flags] -- release, eventfd --> W
  A -- admitted refs, ready ring --> L[consensus process, leader: xe_src_adm.tl, xe_pipe]
  L -- finalized and dropped refs, fin ring --> A
  W -- not mine, or another refusal --> P[today's path: rfr ring, pl_admit]
```

- No mempool process: xe's intake owns the mempool role whatever TL_SPLITVAL says, and the node's state is held
  once. Today's mempool process (node/spv.tl) mirrors the whole state (ovl_mirror) to run pl_admit beside the
  consensus process, a second copy that grows with every block; admission's reads (balances, seen slots, the
  account index) are the consensus process's own, so xe's intake does not fork it. The front workers fork from the
  consensus process without the state (node/val_harness.tl vh_fork_idle), after xe's rings exist.
- Build: node/rpc_fw.tl carries `const FW_XE = 0;` and xe/xe_src.tl `const XSV_ADM = 0;`, and the code branches
  on them (rpc_fw.tl in fw_parse, fw_answer_conn, fw_answer_head, fw_loop, fw_child and fw_close; node/spv.tl in
  spv_start; node/val_glue.tl where the front workers start and in node_intake; xe_src.tl in each xe_src_*). tl0c drops a
  branch on a false constant, calls to undefined functions included, so the full and disk3 validators and the
  offline builder are unchanged. node/sources.sh, for STATE_FILES=xe, makes copies with the constants at 1:
  node/rpc_files.sh links rpc_fw.tl's with xe_in.tl after it, scripts/node-devnet/build-validator.sh links
  xe_src_adm.tl and xe_src.tl's in xe_src.tl's place.
- Start (spv_start, xin_start): xe's allocator planned and opened (the account index, admission's pool slab
  XM_R_RECS, the workers' xe_fe staging), one ring (4096 XR entries) and one 16 MiB arena per front worker, the
  ready ring and the fin ring (u32 refs, the power of two at least the pool's slots each), then the workers forked. Roles (xq_set_role): XIN_RA (2) the
  consensus process, XIN_RF + s (16 + s) front worker s. Every shared word has one writer.
- Worker: a complete keep-alive eth_send... request goes to xe_fe_stage first; a staged record of the hot shape is
  queued on its connection as an xe request (its position in the worker's ring), anything else goes today's path at
  once. Once per loop, after today's recoveries flushed, xe_fe_batch completes the staged batch and xin_fw_flush
  publishes the records (raw bytes into the arena, raw_ref the arena offset). With records out it sleeps with its
  asleep word set, so admission's rfr_wake reaches it (its 2 ms wait the backstop). The facts the hot shape needs
  (chain id, gas constants) and admission's pooled count come on a shared page admission writes.
- Admission (node_intake's hook, between network polls, and before each selection): xin_drain frees the fin ring's
  refs (xe_adm_fin), drains every worker's ring, up to 255 records a worker a pass, admits them in place in
  contiguous runs with xe_adm_batch over the arena (each record's verdict written into its flags), releases them
  with their arena bytes, wakes the worker through its eventfd (the workers share the consensus process's file
  table), and puts admission's ready queue onto the ready ring. The head's facts (wall-clock seconds, the head env's
  base fee, the head env's gas limit) are set first: a hot transaction whose max fee is below the base fee is
  refused (XAD_R_FEE) and goes today's path, where pl_admit queues it (its pending line, pl_resub), rather than onto
  the ready queue, where the kernel would strike it (XE_INV_PRICE) until dropped. A stats line once a second: `node: xin
  in/adm/rdy/fin/pool`.
- Answers, per connection in order with its other requests: admitted, xe_fe's answer (rpc_one's bytes); XAD_R_DUP,
  {"code":-32000,"message":"already known"}; XAD_R_FULL, {"code":-32003,"message":"txpool is full"}; and while
  admission's pool holds xin_full_at() (the pool's slots - 4096) refs or more, "txpool is full" at once, before staging, with no hold
  loop. Any other refusal (the balance, the window, a bad signature, ...) sends that request on today's path from
  there, so its answer is pl_admit's whatever it says.
- General tier: everything that is not xe_fe's hot shape (EIP-1559 transactions, 0x76 ones on protocol or 2D
  nonces, fee-token payers, sponsored ones, several calls) and the hot-shape ones admission refuses for a reason
  pl_admit may not share still take today's path, so their answers are pl_admit's; peers' gossip and the node
  input's M file reach the same mempool. Admission's step then pools each new mempool entry as a general record
  (xin_mfeed, xe_adm.tl xe_adm_put: hot bit clear, no columns, no index, no pending cell or debit, since pl_admit
  checked it), as the v0 feed built them (hash, sender when the node has it, gas limit, raw bytes), up to 255 a
  pass; the leader runs them in its general segment by ref. Each pass's pooled refs, hot and general, go to
  xe_adm_fps, which keeps a footprint for each general one with one spec-defined call. The mempool entry stays
  until the finalization of the block that includes it (the seal's kept hashes), and a dropped ref takes it out
  (xsa_unpool). A transaction over XAD_RAWC (512) bytes is left in the mempool and not proposed (counted: the
  stats line's `mp/big/fp`).
- Leader: xe_src_adm.tl (xsa_*) behind xe_src.tl's names. Admission's step ends by moving the ready ring's refs onto
  the leader's own queue (xsa_pump); pop, requeue (head) and retry (tail, dropped after XSV_TRIES) stay there; fin
  and drop queue refs for the fin ring, which the next step sends. The pipeline's calls, under the voter's handlers
  (@run: nothing they reach allocates), never touch the rings. Records and raw bytes are read in place in the pool
  slab (xe_src_rec, xe_src_raw).
- RPC: with no mempool process, every call the front workers do not answer themselves (eth_blockNumber,
  eth_getBlockByNumber, eth_getTransactionReceipt, ...) reaches the consensus process through their rings and is
  answered between its steps from its own RPC store, which files a finalized block's header, transactions and
  receipt data (node/rpc.tl) before it moves the head eth_blockNumber reports, in the same process. So a reported
  block is readable at once, with its receipts; tests/xe/in.sh checks it while transactions arrive and land. The two rings are the seam admission's own process takes (the default, section 8), its state
  reads served from caches the leader publishes.

Run: build with `STATE_FILES=xe sh scripts/node-devnet/build-validator.sh seed/tlc <out>` and start it as any
validator with its RPC on; `bash tests/xe/in.sh` (scripts/test.sh GROUP=xe, xe_in) runs a lone xe validator and a
full one on tests/node/pipe_devnet's one-validator genesis, sends both the same eth_sendRawTransaction calls over
HTTP (tests/xe/in_send.sh: txgen's hot shape, and a general mix of EIP-1559, protocol-nonce, 2D-nonce, fee-token
and sponsored transactions) and checks the answers byte for byte (but each run's hashes), that every admitted
transaction landed, that xe's pipeline proposed them, the full node's import of the xe chain (pipe_devnet), that no
mempool process ran, that no other process of the xe validator holds a quarter of its memory (PSS), and that every
block eth_blockNumber reports is readable at once with a receipt for each of its transactions. `bash
tests/xe/big.sh` (GROUP=xe, xe_big) sends a lone xe validator a burst of 34,000 hot transfers (pipelined single
requests over keep-alive connections: xe's front workers take single requests, a JSON batch goes today's path) under
a long cadence and build deadline (pipe_devnet's VAL_T, VAL_K) and a 4G gas limit, so one block holds 30,000+ of
them (xe's selection cap, PR_MAXTX 32,768), reads every block and that block's body and receipts over the RPC, and
compares them with the full node's replay of its block store (pipe_devnet's STORE_HOOK): the same JSON.

Indicative (a 48-core box, the test's one-validator devnet, 40 transfers; not a benchmark): the xe validator's
admission stats `in/adm/rdy/fin/pool 60/40/40/40/0 refused 2:10 4:5 9:5` (the 10 repeats, 5 expired, 5 unfunded);
its processes: the consensus process 1,344 MB RSS (1,159 MB PSS), two front workers ~36 MB PSS each, 18 idle
recovery and helper processes ~8 MB PSS each. The full validator on the same run: consensus process 567 MB PSS and
its mempool process 670 MB PSS (the mirrored state), plus its workers.

The account index's @insns budgets (xe/xe_aix.tl) are the validator's: with the intake, xai_plan and xai_init run in
the validator, so its hash keys and probe cap are no longer constants there and xai_home, the probe loops and the
batch forms cost what check0 measures on the xe validator (the probe ~39 instructions a cell there).

Not yet: transactions over 512 bytes reach the mempool but no block while the intake is on; a hot-shape
transaction that reaches the mempool by gossip as well as admission by the RPC is pooled twice (the second copy
fails at execution and is dropped after XSV_TRIES blocks).

## 8. Admission in a process of its own (the default; TL_XE_ADM_PROC=0 turns it off)

With the intake of section 7, a front worker answers a request only once admission decided it, and admission ran
in the consensus process between the leader's steps: an answer waited for the leader's next intake step, up to a
whole build (100-300 ms), so one sender pipe was answered at the leader's pace (bench box, one txgen pipe at 50k
offered: xe's intake was offered ~34.2k against ~41.2k for disk3's default). Admission's own process (the default since
it was measured on the box, below; TL_XE_ADM_PROC=0 keeps the old path; src-tl/xe/xe_in.tl) moves admission into a process of its own, so an answer waits for
admission alone. The node's state stays in the consensus process only: admission's process holds none and reads
what the leader publishes.

```mermaid
flowchart LR
  W[front worker s] -- XR records + raw bytes, xq ring s --> A[admission's process: xe_adm over the pool slab, its seams read the caches]
  A -- verdict in the record, release, eventfd --> W
  A -- admitted refs, ready ring --> L[consensus process: leader, mempool feed, state]
  L -- finalized and dropped refs, fin ring --> A
  A -- asks: a balance by account index, a token's policy --> L
  L -- caches in shared memory: seen values, balances, token policies, head facts --> A
```

- **The process.** Forked once by the consensus process right after the front workers (spv_start's xin_start),
  without the state (node/val_harness.tl vh_fork_idle, as the workers), so it holds their eventfds and ring
  header and wakes them as before. PR_SET_PDEATHSIG; it pins itself (TL_XE_ADM_CPU=c, else role A's CPU in
  src-tl/xe/xe_topo.tl's table, XE_TOPO or its default `A:4`, folded onto the allowed CPUs), builds its own
  generated code and attaches the pool slab, the footprint region and the account index (xm_attach). The
  leader checks once a second that it runs (wait4) and stops the node if it died. Role XIN_RAP (3): it owns the
  worker rings' and arenas' consumer ends, the ready ring's producer end, the fin ring's consumer end and the
  request ring's producer end; the consensus process (XIN_RA) the others. Its loop (xin_aloop): a pass when a
  ring holds unreleased entries (two shared words a ring, no clock read otherwise), 64 empty passes spinning,
  then 50 us timed naps (1 ms once idle for ~2,048 passes, so an idle node's admission wakes 1,000 times a
  second).
- **Two admissions, one slab.** Admission's process admits the hot records into pool slots 0 .. the pool's slots -
  XIN_GEN (xin_alo) and footprint slots below XIN_FPA (8,192); the consensus process keeps the top XIN_GEN
  (16,384) slots and the other footprint slots for the general records it pools from its mempool (xin_mfeed,
  xe_adm_put), queues them on the leader's queue itself and frees them itself (xe_adm.tl xe_adm_part: each
  process's xe_adm hands out only its slots). The workers' "txpool is full" bound reads admission's pooled count
  with the leader's slots counted full, so xin_full_at() keeps its meaning.
- **The pool's size, at startup.** xe_seam_node.tl xe_adm_size picks the slots once, before xm_open and any fork,
  and logs them ("node: xe pool slots=N by=floor|rate|memory|TL_XE_POOL rate= memory_max= slab_mb="):
  TL_XE_POOL=<slots> when set (at least 65,536); else, when TL_XE_POOL_RATE=<tx/s> is set, 2 s of that rate,
  at most what 2% of the cgroup's memory.max buys at XAD_SLOTCOST (1,280) bytes a slot, at least 2^18; else (the
  default, and also when memory.max is unlimited or unreadable) the floor, 2^18 (262,144: pools of 200k and 300k
  slots measured no tx/s or memory difference at 150k or 200k offered); always at most XAD_PMAX (2^19). The
  memory.max is the node's own cgroup's (xsn_memmax: /sys/fs/cgroup, the path of /proc/self/cgroup's "0::" line,
  /memory.max), else, when that file says max or cannot be read, the cgroup root's (/sys/fs/cgroup/memory.max). The shared slab (768 B a slot) and the rings
  are mapped at that size and prefaulted by xm_open; the private per-slot tables are sized for XAD_PMAX and only
  the part the pool uses is touched (xin_pop_tables). Per 2^17 slots: 96 MiB of slab and 1 MiB of rings shared;
  8 MiB pending and 16 MiB debit cells and 7 MiB of per-slot tables in admission's process; 3.25 MiB of the
  leader's (xe_src_adm.tl).
- **The account index and the token columns.** TL_XE=3's x3 takes admission's account indexes and token columns
  as the kernel's (xe_idx.tl xi_ax). The index has one writer, admission's process: the consensus process
  indexes the fee manager in xin_init before the fork and names admission's process as the writer
  (xe_idx.tl xi_wpid), so the leader's x3 only finds (xai_find) and an address with no index takes the
  generic path. Admission's process takes no token column past the fixed two (pathUSD 0, AlphaUSD 1;
  xe_adm.tl xe_adm_tfix), so the columns the leader's x3 numbers in its own process never clash with a
  record's; a hot transfer of another token is admitted as the general tier.
- **Reads without the state** (src-tl/xe/xe_seam_node.tl, xsn_ap): caches in shared memory, each with one writer
  under a sequence word that readers check before and after (a torn read is retried, then taken as unknown):
  - seen: admission's process is its one writer. The leader sends a finalized block's refs back on the fin ring
    with bit 31 set (XIN_FINC; a dropped ref without), and admission, as it frees such a ref (xe_in.tl xin_fins),
    puts its seen key and valid_before (2^19 buckets of three cells, 32 MiB; a full bucket overwrites its
    soonest-expiring cell, counted). Until then its pending cell refuses a repeat (XAD_R_DUP: "already known"),
    from then on the seen value does ("already included"), with nothing between; a block that dies leaves nothing
    to take back. The leader writes no seen value. The kernel's x3 seen table is not used: it is a cache filled
    per block, where a missing cell says nothing. The cache holds about 1.57M cells while admission
    takes valid_before up to 300 s ahead, so at high rates with long windows an included transaction's cell is
    overwritten while it can still be repeated: each bucket keeps the latest valid_before of a cell of another
    key it overwrote (its fourth word), and a record whose key has no cell but whose valid_before is at most that
    (a repeat's seen value is its own valid_before) is not known: it goes today's path, whose pl_admit reads the
    committed seen value (xe_seam_node.tl xsn_sunk; counted, `sx`), or stays "already known" if pending. A fresh
    transaction signed later than the overwritten ones has a later valid_before, so under one window it is never
    sent there. TL_XE_SEEN_SB (a test's) keeps the cache in fewer buckets; tests/xe/in.sh's xe run uses 1.
  - balances: one 64-byte cell per account index of admission's index (TL_XE_ACCTS, 8 MiB at 131,072): the code
    check and pathUSD balance xsn_bal_read gives, and the head number it was read at. A cell is filled when
    admission asks (the request ring, 16,384 entries of 32 bytes, an ask repeated at most every 20 ms) and read
    again for every sender whose transaction the leader finalized, before that ref goes back on the fin ring
    (xsa_flush -> xin_lref): admission frees a pending debit only after the cell shows the block that spent it
    (a cell that shows it earlier counts the debit twice, which only refuses more, as before). A cell older than
    256 heads, never filled or torn is not known: the record is parked (xin_park: copied with its raw bytes
    into a table of 4,096, its ring entry and arena bytes released with the run, the entry's verdict
    XadRej.Wait, 16, which its worker takes as not decided yet), and the records behind it go on. Every 0.1 ms
    while records are parked, admission walks them in arrival order (xin_wretry) and decides each whose cell
    the leader filled since, writing the verdict into its ring entry and waking its worker; a record whose
    sender (one of 16,384 buckets by address) has a parked record is parked behind it, so a sender's records
    are still decided in arrival order. The worker sets a decided request held behind a parked record (its
    own, or its connection's first request's) aside and answers it when that verdict comes, so other
    connections' answers go on meanwhile; one connection's answers stay in request order, and the worker
    frees ring positions in order, so a parked record still holds its ring's room until it is decided. With
    the table full a record waits in its ring as before (the records behind it with it; their senders are
    asked in the same pass, so one leader step fills them all). A sender with no index yet (admission
    indexes a sender only once it pays, section 5) has a cell by address instead, asked for and waited on (or
    parked) the same way (8,192 buckets of 4 cells, 2 MiB; a fill takes the address's cell, else its bucket's
    oldest), which also stands in for a just-indexed sender's cell until the leader fills that one. A sender
    the index cannot take (full, or in its stash) has no cell: today's path answers it.
  - token policies: up to 8 tokens (512 bytes), each added on admission's ask and read again at every new head
    number; a token not there yet is not hot (the general tier: admitted all the same, the answer unchanged).
  - the head's facts (timestamp, gas limit, number, base fee) on the control page under a sequence word; until the leader
    published them every record is refused XAD_R_HEAD and goes today's path, as before the first drain.
- **Answers.** Byte for byte the full node's (tests/xe/in.sh, the default): admitted, "already
  known", "txpool is full" and "already included" as in section 7, every other refusal on today's path. A
  transaction admission sent to today's path is remembered (65,536 direct-mapped cells of replay key and
  valid_before) and sent there again when repeated (XIN_R_FWD, 15), so a transaction pl_admit took into the
  mempool is answered "already known" by pl_admit rather than admitted a second time beside it.
- **Leader's step** (xin_lstep, node_intake's hook): the facts, admission's asks filled from the state, the
  mempool's general records pooled and queued, admission's ready refs onto the queue and the finalized ones back
  (each sender refreshed first), the stats line. The stats line keeps its fields (in/adm/rdy/fin from admission's
  process, pool both, fp both) and adds ` ap cpu/wait/fwd/ask/askd/fill/ref/tok/sp/sd/ev/sx/pass/nap/flt/park`
  (admission's CPU + 1, record-passes a ring spent waiting for a balance with the parked table full, repeats sent
  today's path again, asks and asks dropped, the leader's fills on asks, refreshes at finalization and token
  reads, seen cells put, taken back and overwritten early, records sent today's path for a seen value the cache
  could not know, admission's passes, naps and page faults, records parked for a balance) and, in both settings,
  ` abusy_us`: admission's
  time in passes that had records or fins.
- **One copy of the state.** in.sh's check holds: admission's process maps no state; on the test's devnet its PSS
  is ~110 MB (its tables, its share of the slab and caches) against the consensus process's ~530 MB.

Measured (the dev Hand, indicative only: an AMD EPYC 8224P with 5 CPUs shared with other jobs, runs vary by
15% or more; not a bench-box result). scripts/engine/xe_adm_lat.sh on tests/node/pipe_devnet's lone validator
(TL_XE_SRC=1, default cadence): 1,000 warm-up transfers (one a sender), then 40,000 txgen tip20 transfers from the
1,000 funded senders over one keep-alive connection, open-loop at 20,000 a second (scripts/engine/xe_adm_lat.py:
each request's latency from its send to its answer); CPU from /proc over the 40,000; abusy_us the stats line's.

| Setting | Sent (tx/s) | Answer p50 / p90 / p99 / max | Admission time (abusy) | Admission's process CPU | Consensus process CPU |
|---|---|---|---|---|---|
| in the consensus process (default) | 5,335 (the pipe backs up) | 516 / 699 / 826 / 878 ms | 8.8 us/tx | | 2,500 ms (62 us/tx) |
| TL_XE_ADM_PROC=1 | 19,997 | 0.61 / 1.95 / 7.7 / 13.7 ms | 2.6 us/tx | 230 ms (5.8 us/tx, its idle polls and naps included) | 1,460 ms (37 us/tx) |

At 10,000 a second (the binary before the token table's prefill and the idle naps): default p50 440 ms, p99 909 ms
(5,065 sent a second), TL_XE_ADM_PROC=1 p50 0.48 ms, p99 5.2 ms (all 10,000). Every transfer was admitted and
landed in both. The leader's side of the caches in the TL_XE_ADM_PROC=1 run: 1,336 fills on asks (the warm-up's
senders and two tokens), 8,000 refreshes at finalization, 41,000 seen cells put, none overwritten early.

Not yet: the leader's refreshes read the state once per finalized sender (two reads and a keccak, ~1-2 us), on
the leader's thread; a balance lowered by someone other than its sender (a sponsor's fee, transferFrom, a burn)
reaches admission's cell only at that sender's next finalized transaction or after 256 heads (the kernel still
refuses what it cannot pay); a hot-shape transaction that reached a block only by gossip is not in the seen
cache, so a repeat of it by RPC is admitted (and fails at execution).
