# xe: why the parallel segment equals sequential execution

Status: 2026-11-28, B3. Model and property test: src-tl/xe/xe_ref.tl (sequential, parallel with K shards, builder, verifier, digest), src-tl/xe/xe_adv.tl (adversarial block generator), src-tl/tests/xe_prop.tl (`GROUP=xe bash scripts/test.sh`; 500,000 blocks in xe_prop.heavy). xe's parallel kernel (src-tl/xe/xe_par.tl, below) is checked against its serial twin by src-tl/tests/xe_par.tl. The serial kernel (src-tl/xe/xe_kern.tl) is checked against xr_seq_tx and xr_seq_block on the same generator's blocks by src-tl/tests/xe_kprop.tl (500,000 blocks in xe_kprop.heavy), through the translation of the model's state into the kernel's in src-tl/tests/xe_ktr.tl. The parallel kernel is checked against its serial twin, xr_seq_block and the model's flags on those blocks by src-tl/tests/xe_pprop.tl (P 1, 2, 3, 4, 8; flagged blocks untouched, the builder's deferrals until a block is accepted; 20,000 blocks in xe_pprop.heavy).

The hot shape (each must hold, else the transaction is general and runs in the serial segment after the parallel one):
- a 0x76 transaction at T12+ on the expiring nonce key with valid_before in (now, now + 300], no keychain signature, no key authorization, no authorization list;
- fee payer == sender;
- exactly one call: transfer(to, amount) (68 bytes, selector 0xa9059cbb) into an initialized, unpaused TIP-20 whose policy is ALLOW_ALL with no registry binding;
- the recipient has no receive policy, and the keychain's transient slot holds no transaction key;
- the recipient is nonzero, not a TIP-20, not virtual (TIP-1022), not the receive-policy guard, and not the fee manager or any account the fee path writes;
- the fee token is a USD TIP-20 equal to the block coinbase's validator token. Otherwise there is an AMM swap, and the pool reserves are an order-dependent shared cell;
- plain block execution: no simulation, no tracer.

General transactions include sponsored ones (fee payer != sender), access keys and keychain spends (per-key spending limits are shared state), 2D and protocol nonces (per-account sequences), CREATE, batches, transferFrom/approve/mint/burn, AMM fee routes and contract calls. The builder orders the block [parallel segment][serial segment]. A verifier treats the leading hot transactions as the segment.

The conservative check (a failure on any transaction means the builder defers it and the verifier runs the block serially):
1. Static validity: price, gas limit within the block's and at least intrinsic, the window.
2. Debits. Walk each sender's transactions in block order. Require gl * max_fee_per_gas <= committed[fee token][s] - s's earlier debits in the block. Then require amount <= committed[t][s] - earlier debits, less this transaction's charge gl * price when the fee token is t. Every credit (incoming transfers, fee refunds) is ignored. The check uses max_fee_per_gas, as hd_aa does, not the charged price.
3. Zero balances. When amount > 0, the sender's bound after the transfer is > 0. When amount > 0 and the recipient is not the sender, the recipient's committed balance in t is greater than all of its debits in t in the block. This is checked at the merge, the one place that sees the recipient's shard.
4. Nonce. Position j of the segment marks ring slot (ring_ptr + j) mod R, and j < R. The committed seen[h_j] <= now. The committed seen[old_j] <= now, where old_j is the committed ring[slot_j]. h_j differs from every earlier h_i, and old_j differs from every earlier h_i.
5. Block gas: sum of gas limits <= block gas limit. hd_aa checks only each transaction's own limit, so this is the builder's job.

Why it holds:
- Debits. Every debit of an account comes from its own transactions, because fee payer == sender == transfer source. Its shard runs those transactions in block order, so the shard's bound is the committed balance less exactly the debits sequential execution has applied by then. Every earlier transaction passed: it charged gl * price and, when its call succeeded, the amount. The sequential balance is that bound plus the credits received so far, which are >= 0. So each check that passes on the bound passes sequentially: the fee check (>= gl * max_fee), the precharge (>= gl * price), and the transfer's InsufficientBalance check (the call succeeds).
- Gas and status. A transaction's gas depends on its own fields (fee token == transfer token warms the token's slots and the sender's balance slot) and on which of the sender's and recipient's balance values are 0: at transaction start, after the precharge, after the transfer. The SSTORE table and TIP-1060 make these matter: x -> 0 mints a credit to the token's counter (a shared cell), 0 -> x pays 245,000 gas and settles against that counter. Condition 3 makes every such value nonzero in both executions. A bound > 0 implies the sequential value is > 0. The recipient's lower bound, committed less all its debits, is >= 1 throughout. The equalities the SSTORE table reads (orig vs current vs new) are unchanged, because all three sequential values differ from the bound's by the same credit sum. So no credit is minted or spent, and gas, refund (0 from T7), charge, refund to payer and status are the same in both.
- Commutative effects. Each transaction's effects are additions and subtractions: sender minus charge and amount, recipient plus amount, sender plus refund, fee manager plus actual (its "an underflow writes nothing" never fires: it just received the charge), collected_fees[coinbase][fee token] plus actual. The owner shard of each cell applies them in any order. No intermediate value is read, because every check was proven on the lower bound. Credit counters are untouched.
- Nonce. With every transaction valid, the pointer advances once per position, so slot_j is known ahead. Positions interact only through equal hashes:
  (a) the same hash inserted twice: sequential execution rejects the later one as a replay, so it is excluded;
  (b) one slot written twice (j >= R): the later finds the earlier's live entry, so it is excluded;
  (c) a hash inserted at i and evicted at j > i: still live at j, so it is excluded;
  (d) a hash evicted at j and inserted at i > j: allowed. The merge applies every eviction (seen = 0) before every insert (seen = valid_before), which is the sequential result.
  Evicting one hash twice writes 0 twice. seen only rises to a value > now or drops from <= now to 0 within a block, so a committed check that passes passes sequentially.
- Receipts and the rest. Cumulative gas is a prefix sum of per-transaction gas, the bloom an OR, fees a sum. The serial segment then runs on the merged state, as sequential execution continues past the segment. None of the checks depend on K.

Guarantee: when nothing is flagged, the result is byte-identical. Otherwise only the transactions before the first flagged one are known to match one by one, so the verifier runs the whole block serially. tests/xe_prop checks all of this on adversarial blocks for K = 1, 2, 3, 8. Each of four broken variants of the parallel model fails: credits counted, the zero-balance rule dropped, the nonce conflict rule dropped, inserts merged before evictions.

## What the real handler does that the claim rests on (file:line at 5ba9c7bf)

1. The claim as stated is not enough. Per-transaction gas depends on zero balances. The transfer lane refuses x -> 0 and 0 -> x (src-tl/node/handler_ft.tl:1345 sender, :1364 recipient, "a TIP-1060 credit") and the generic path charges for them: node/pc.tl:362-367, exec/tempo.tl:393-470 (tp_sstore_credits), exec/tempo.tl:500-548 (tp_settle_credits). On a transfer token balance (not the fee payer's fee-token slot), x -> 0 mints a credit on the token's counter. 0 -> x pays an extra 245,000 (TP_CREDIT_VALUE, exec/tempo.tl:30) in the default Refund mode and is refunded at the end only for as many credits as the token's counter holds (credits other transactions mint). A recipient whose balance is 0 at commit but credited earlier in the same block pays different gas, and so do the refund, the payer's balance and cumulative gas. Hence conservative condition 3 above. Mutant 2 shows it is needed.
2. Not every x -> 0 mints. The fee payer's fee-token balance slot is non-creditable (collect_fee marks it), so emptying it only reads the counter: node/pc.tl:362-364 (np_noncred, np_credit_read at pc.tl:438). I modelled it: when fee token == transfer token, a sender emptying its balance mints nothing.
3. SSTORE gas uses the value at transaction start (state.tl:1411/1437 reset orig at tx begin). With fee token == transfer token the precharge has already written the sender's slot in the same transaction, so the transfer's SSTORE is warm (100) instead of reset (2900), and the paused, binding, slot-7 and from slots were warmed by the fee lane (handler_ft.tl:808-930). Gas differs by about 10k between fee token == transfer token and !=, though it is static per transaction. T7 table: SET 5100, clear refund 0, refund cap = gas used (exec/gas.tl:297-300).
4. The fee check uses gl * max_fee_per_gas (handler.tl:2676, hd_ftf_resolve :798), but the charge is gl * effective price (handler.tl:2809). Both round up separately: ceil(gas * price / 1e12) (handler.tl:23, hd_spend :1039). The conservative bound must use the max fee.
5. Order in hd_aa: fee check (2683-2694), then nonce mark (2751, hd_inv 17 at 2756), then precharge (2809ff). Any failure drops the whole journal (hd_tx_drop). A call failure reverts only the call (jr_revert(snap), 2893/2981): the fee and nonce stay, status 0, gas consumed. I modelled InsufficientBalance as a revert that keeps the gas used so far, and out of gas as consuming all of gl.
6. The ring holds 3,000,000 entries from T11, not 300,000 (handler_ft.tl:628; pc_lg_nonce.tl:153/174/215/217 has 300000 pre-T11 and 3000000 from T11). The window is (now, now + 300] (handler_ft.tl:590). hd_aa first rejects now >= vb (handler.tl:2303, inv 4) and vb == 0 (2723, inv 16).
7. The replay test is seen[h] > now (handler_ft.tl:600), so a hash whose valid_before has passed can be reused at once even while it is still in the ring. A hash can then sit in two ring slots. Its single seen entry blocks eviction of the older slot until the newest valid_before passes (6, handler_ft.tl:616), and evicting either slot clears it (618-620). The model reproduces this.
8. Eviction is checked against the hash at the slot, so the "per-position independence" needs three in-segment exclusions (dup hash, slot reuse when the segment is longer than R, insert at i < evict at j) plus an evictions-before-inserts merge order. Mutants 3 and 4 show both are needed. Because the j-th slot is ring_ptr + j only if every earlier hot transaction marked, any invalid hot transaction in the segment must be flagged.
9. Fee post: the fee manager's balance less the refund, where "an underflow writes nothing" (handler_ft.tl:965-972), then the payer plus the refund, then collected_fees[coinbase][validator token] += actual (1031-1044). That cell is keyed by coinbase. The fast lane requires the validator token == fee token (840, 955). Otherwise there is an AMM route, which I put outside the hot shape (pool reserves are order-dependent).
10. hd_aa checks only each transaction's gas limit against the block gas limit (handler.tl:2282). The cumulative limit is the builder's. Self-sponsorship is invalid from T2 (handler.tl:2544). hd_ft_admit refuses sponsored transactions (handler_ft.tl:62) and any TL_PAR record (px_rec != 0, :55), so the existing parallel importer and the lanes never run together.
11. The transfer lane sends to the generic path any self-transfer (handler_ft.tl:1220), any recipient that is a TIP-20, virtual or the guard, and any receive policy. The model gives self-transfers the generic semantics: same slot written twice, warm second load, and refund 2800 when the slot returns to its original value. It keeps them in the hot shape, which the property shows is sound under condition 3. The access set is then {sender, fee token, token}.
12. Modelling decisions that do not touch the claim: fixed intrinsic gas (35,000) and floor; price scale 1e3 instead of 1e12 so rounding bites; the window and ring size are parameters (2-12 s, 16-64 slots); one 2D nonce key per account; the fee manager is a cell, not an account; the bloom is one bit per log.


## The kernel (X-M2)

Code: [src-tl/xe/xe_par.tl](../../src-tl/xe/xe_par.tl) (xe_par_block, xe_ser_block, the phases; prefix xy_), [src-tl/xe/xe_pool.tl](../../src-tl/xe/xe_pool.tl) (the shard pool, prefix xh_, which xe_topo.tl replaces). Test: src-tl/tests/xe_par.tl (GROUP=xe). Benchmark: scripts/engine/xe_par.sh (src-tl/xe/drivers/xe_parbench.tl).

xe_par_block(slab, ns, refs, n, res, ws, dg) runs a block of n transactions, given as n u32 refs into a slab of ns decoded records (XR, src-tl/xe/xe_rec.tl: admission's pool slab, the record at slab + 256 * ref), on P shards over the kernel's state; xe_ser_block(slab, ns, refs, n, res, ws, dg) runs the same block through the kernel's own xe_batch on one core. Neither writes a record. Both leave each position's status | gas << 8 in its 8-byte result cell (res, shared with the pool's workers; the fee follows from the gas: xe_res_fee), and the digest words at dg: a sum over transactions of a mix of (position, result cell), total gas, total fees, write-set bytes. When xe_par_block returns 0 the state and every result cell equal xe_ser_block's.

**Flagged blocks.** xe_par_block returns 1 + the first flagged position and the committed state is exactly as before the call: route, phase A and the merge check write no state (only private maps, the shards' lists, the shared debit/credit cells, which are zeroed before return, and the result cells, which then mean nothing). There is no undo log and no shadow copy. The builder defers the flagged transaction; a verifier runs the block with xe_ser_block from the same state. Every position before the first flag passed phase A with the serial run's status and gas.

**Ownership.** Account idx belongs to shard idx % P (or contiguous ranges of [0, nacct): the benchmark measures both). A replay hash belongs to the shard whose range of seen cells (2^23 / P each) holds its home cell. The leader L, the calling process, is shard 0; P - 1 workers are forked once by xy_open, pinned one per CPU, and sleep on a futex between blocks.

**Phases**, each ended by a barrier (L gathers every worker at the step, does its serial part, releases it with a decision):

| phase | each shard | state |
|---|---|---|
| route | its n/P slice of positions to their senders' owners | reads |
| A | its senders' transactions in block order: the static checks, the fee check on gl * max fee and the transfer against committed less the sender's own earlier debits (credits never counted), the sender's zero-balance rule, the nonce at slot ptr + j against the committed seen and ring; a pass writes its result cell, adds its debits to its own accounts' debit cells, sends a credit to the recipient's owner and an insert and an eviction to the hashes' owners; a failure flags it and stops its sender | reads |
| M | its credits: the recipient's committed balance above all its own debits (condition 3's second half), committed plus all credits below 2^128; its hashes: a hash inserted twice, a hash evicted at j after an insert at i < j (the later position is flagged) | reads |
| L | the first flag over all shards, and the fee manager's balance and collected fees against overflow: a flag ends the round | |
| B1 | its balance cells, once each (committed - debits + credits), then its evictions | writes |
| B2 | the ring slot of each hash it owns, then its inserts (every eviction before any insert) | writes |
| L | ring pointer, fee manager balance, collected fees, status count | writes |

The debits a pass adds are its actual fee and its amount, not gl * price: the refund (gl * price less the actual fee) goes back to the sender in the same transaction, before any later one, so the bound stays at or below the sequential balance and the argument above holds. The kernel therefore flags fewer than the model's rule 2 where only refunds cover a later transaction (tests/xe_pprop counts these and checks each is explained so). A sender stops at its first flag: none of its later transactions runs, so its debits count only up to there. Every flag then depends on the block alone, not on P (the test checks that the first flag is the same for P 1, 2, 3 and 8, and equals an independent reference's).

**Seen table.** The seen table is open addressing over the whole table, so a shard changes only cells of its own range: an eviction or insert whose run (its home to the first empty cell) reaches the range's end goes to L, which runs those alone after the phase's barrier (with the ranges' ends at 2^23 k / P, a few in a million at the steady state's load).

**Write set** (ws != 0): each shard emits the final value of each key it owns into its own slice, once a block: the kernel's XW_BAL per balance cell, XY_W_RING (slot, hash) and XY_W_SEEN (expiry, hash; 0 when evicted and not inserted again); L appends xe_close's entries. xe_st.tl's kids come when L interns the keys.

**Not here:** cumulative gas per receipt (the block total only), logs and blooms (the kernel has none), the block gas limit's sum (condition 5, the builder's: the kernel checks each transaction's own limit).

**Memory.** The pool's shared regions (the shards' arenas, the debit/credit columns, the write-set slices) are xe_mem.tl regions XM_R_PAR, XM_R_PDC and XM_R_PWS (xy_plan, before xm_open, beside XM_R_KERN for the state); every worker calls xm_attach before its first block, since a forked process has none of the shared mapping's page tables. The benchmark meters page faults per block in L and in every worker (faults=, wfaults=: 0 on the Hand). Without a plan (the test's five states) xy_open maps the regions itself. The seen table is used only through xe_kern.tl's functions: xe_seen_find, xe_seen_put, xe_seen_del, and the queries added for this kernel, xe_seen_home, xe_seen_val, xe_seen_run (where a probe run ends, for the range check), xe_seen_slot and xe_pf_seen.

**Tokens.** XhOwn (unit, until fork) is a process's own shard identity: made by xh_own in the process that uses it, so a worker cannot pass on the leader's identity it inherited. A round is session XhRound on L (posted, gathered, released, finished on every path) and XhTurn on a worker (taken, arrived at, rested).

**Tests** (tests/xe_par, 2,000 blocks; tests/xe_par.heavy 20,000): five copies of the kernel state in lockstep, S serial and four parallel ones with P 1, 2, 3, 8 of one pool. Blocks have shared recipients, senders spending their whole balance, recipients at 0, balances near 2^128, a fee manager near 2^128, duplicate and replayed hashes, hashes evicted earlier or later in the same block, hashes in two ring slots, ring wrap, colliding seen tags and seen runs across the shards' ranges (homes clustered below the ranges' ends; chains also force deferral with a margin). Half are built (the reference's flags dropped one by one). Per block: the flag equals the reference's for every P; a flagged run leaves the state as it was, and running the block serially then matches S; an unflagged run's state digest and result cells (and fees) equal S's and every serial transaction is XE_OK; before a flag, phase A's result cells equal the serial run's; each block's refs are a permutation of the slab's slots, and the builder drops a flagged transaction by its ref; the write set names each balance key once with its final value. Every chain end checks the seen cells logically against S. Three mutants must fail: no recipient zero-balance rule, inserts merged before evictions, no sender zero-balance rule.


**Measured** on the bench box (EPYC 9254, CPUs 0-7, 2 MiB pages; scripts/engine/xe_par.sh N=3, blocks of 20,000 transfers in the steady state; the branch at 4d0cbfa, before the kernel's 8-byte seen cells), ns per transaction, medians:

| run | 20k accounts | 1M accounts | vs serial |
|---|---|---|---|
| xe_ser_block, one core | 114.9 | 134.7 | 1 |
| xe_par_block P=1 | 261 | 337 | 0.44 / 0.40 |
| P=2 | 153 | 187 | 0.75 / 0.72 |
| P=4 (contiguous ownership, pmode 1) | 77 | 99 | 1.49 / 1.36 |
| P=6 | 54.5 | 67.2 | 2.1 / 2.0 |
| P=8 | 85 | 97 | 1.35 / 1.39 |

At P=8 the shards span CCD0 and CPUs 6-7 of the next CCD, and the barrier wait grows to about 350 us a block. The three passes cost 2.3-2.5x the serial kernel's one at P=1, so sharding pays only within one CCD (P=6, 2x), and the hot transfer shape does not need it: the serial kernel alone runs it at about 95-115 ns/tx (with the 8-byte seen cells), far inside the budget. xe_par_block stays for the heavy and footprint-bound operations, where a transaction's own work dwarfs the three passes.



## Footprint scheduling: general ops in the parallel segment

Status: 2026-11-29, model only (no kernel uses it). Code: src-tl/xe/xe_ref.tl, its last two sections (the general ops and xr_seq_gen; the scheduler xr_fp_block and the builder xr_fp_build), src-tl/xe/xe_adv.tl (xa_fp = 1 turns the general ops' cases on; off, every older driver's stream is unchanged), src-tl/tests/xe_fprop.tl (GROUP=xe; 500,000 blocks in xe_fprop.heavy).

Above, every general transaction runs in the serial segment. Gen0 now emits each spec-defined op's footprint (P_fp_OP, docs/HILLCLIMB.md "Implemented: footprint"): its storage cells from calldata, each with a class (read: never written by the op; additive: changed only by += and -= and read only by monotone requires; exact: written by = or read as a value), its require windows (a require needs the cell at least, or at most, some amount) and whether it is written. The model adds docs/HILLCLIMB.md 3.2's order class for a queue, a serialization point. A general transaction that calls one such op can then sit in the parallel segment when nothing else there can tell the order apart.

The ops modelled, each paid by its sender on a 2D nonce:

| op | cells and classes | footprint |
|---|---|---|
| TIP-20 mint(to, amount) | total_supply additive with an upper window (the cap); supply_cap read with a lower window; balance[to] additive; the issuer role read (the call's prelude) | tlg_tip20_core_fp_mint (node/pc_lg_tip20_core.tl) |
| burn(amount) | balance[from] additive, lower window; total_supply additive; issuer role read | tlg_tip20_core_fp_burn |
| setSupplyCap(cap) | total_supply read, upper window; supply_cap exact; issuer role read | tlg_tip20_core_fp_set_supply_cap |
| setRole(account, has) | role_admins[role] read; roles[account][role] exact; at depth 1, roles[sender][admin] read, its key resolved on the committed role_admins, which nothing in the segment writes | tlg_tip20_node_fp_set_role (node/pc_lg_tip20_node.tl) |
| channel open(payee, channel, deposit) | balance[payer] additive, lower window; the reserve's balance additive; ch_open, headroom, opened_this_tx and storage_credits[payer] exact; escrow is additive in the program but shares the node's packed channel word, so the model keeps the channel's state as one exact cell | gen0 on examples/precompiles/tip20_channel_reserve.tl with node slots added for the run. open is in the spec but not node-bound (tip20_channel_reserve_node.tl binds only the views), so main has no P_fp for it |
| zone portal deposit, withdrawal | unknown: the portal is a proxy to a Solidity contract, not a spec-defined op. Odd chains of the test give it a declared footprint instead: the sender's balance additive with a lower window, the portal's balance additive (a withdrawal: lower window), the deposits-active flag or the sequencer read, and the deposit or withdrawal queue an order cell | declared, not generated |
| vault deposit, redeem | unknown: no spec, and the share price reads assets and shares as values | none |

Every transaction also has its fee cells (the payer's fee-token balance additive with a lower window, the fee manager's balance and collected fees additive) and its nonce (a hot transfer's ring slot, planned as before; a general op's 2D nonce, exact).

**The rule.** Two segment positions that share a cell conflict, and the general one is flagged (the later one when both are general), when either holds it as an order cell; when one only reads it and the other writes it, unless the read is a monotone window and the write additive; or when either holds it exact. Two additive changes never conflict, and neither do two reads. An op with no known footprint is flagged. Then:
- A window on the sender's own cells (its balances: the fee check, a burn, an open, a deposit) is checked in phase A against the committed balance less the sender's earlier debits in block order, as rule 2 does for hot transfers. Here too every debit of an account comes from its own transactions.
- A window on a cell no account owns is checked by the leader against every change the segment makes to it, whatever the order. A mint needs the committed supply plus every mint in the segment to fit under the committed cap (supply_cap is unwritten, by the read rule). setSupplyCap succeeds when that sum is within its new cap and reverts when the committed supply less every burn exceeds it. A withdrawal needs the portal's committed balance to cover every withdrawal from it in the segment.
- Zero rule: a balance a general op credits (mint, withdrawal) has a committed value above every debit of it in the segment, as rule 3 asks of hot recipients, whose rule now counts the general debits too. It keeps the credit's SSTORE off 0 -> x in both executions.
- An op whose outcome only cells nobody in the segment writes decide (no issuer role, a channel already open, deposits off) reverts in both executions and stays, with status 0.

Each flag means a fallback: the builder moves a flagged general op to the serial segment (a flagged hot transfer is deferred as before), and the verifier runs a flagged block serially.

**Where each op runs.** On its sender's shard in phase A: the sender's balances, 2D nonce and storage credits are its cells. Credits go to the recipient's owner shard, as transfers' do. The leader proves the windows of cells no account owns (total supply, the reserve's and the portals' balances) and applies their deltas. An exact or order cell has one writer in the segment, which computes its value from the committed one.

**Why it holds.** Sequential execution runs the segment in block order. At each position's turn:
- Exact, order and plain-read cells are touched by no other position in the segment, so the sequential value is the committed one, which the parallel run reads. An additive cell differs from its committed value only by other positions' deltas. Every require on it is monotone, and its window was proven on a bound that every sequential value lies beyond: the own-debit bound for a sender's balance, since credits only raise it, and the total change in the failing direction for an unowned cell. So every require decides the same way, and the status and the effects (deltas, or exact writes computed from committed values) are equal.
- Gas depends on each balance SSTORE's zero transitions (0 -> x costs 5,100, any other change 2,900). A debit the window covers costs the same whatever the value, and a credited balance is nonzero in both executions by the zero rule. So gas, fee and refund are equal, and the fee cells take commutative deltas as above.
- The merge applies additive deltas in any order (the model applies the general ops last position first) and each exact or order cell's single write. The serial positions then run on the merged state, as sequential execution continues past the segment.
- Every check reads the block and the committed state only (sums over the segment, own-debit bounds in block order), so no flag depends on K, the number of shards.

**Measured** (tests/xe_fprop, K = 1, 2, 3, 8, the property holding in every run). Over 20,000 blocks the builder admitted 8,739 general ops to the segment: 2,300 mints, 1,320 burns, 663 setSupplyCap, 1,552 opens, 886 deposits and 645 withdrawals (declared chains) and 1,373 setRole. 4,934 built blocks mixed hot transfers and general ops in one segment. It kept serial 24,235 ops with no known footprint (vaults, zone ops on even chains, sponsored and 2D-nonce transfers), 16,881 on an exact cell another position touched (the 2D nonce among them), 652 on an order cell, 3,081 reading a written cell, 3,180 on an unproven window, 256 on the zero rule, and 2,527 and 6,394 invalid on their own fields or nonce or short of the fee (the generator draws those on purpose). On the raw candidates in generated order, 738 blocks were accepted with a general op in the segment. 500,000 blocks: 223,309 admitted, no mismatch.

**Mutants.** Five broken schedulers each fail within 2,000 blocks (tests/xe_fprop.run):
- order cells ignored: two deposits on one portal, whose queue's hash chain the merge then builds in the other order;
- windows on committed values: two mints that only together pass the cap both succeed;
- a written cell counted as read only: a mint after setRole revoked its issuer succeeds;
- exact cells ignored: two ops of one sender carrying the same 2D nonce both pass against the committed nonce, though the second is invalid sequentially;
- no zero rule: two mints to an account holding none (0 -> x then x -> y sequentially, 0 -> x twice in parallel: 2,200 gas apart).

The read rule is conservative for setSupplyCap against mint: the supply windows already make that pair commute, because the cap's success needs the new cap to cover the supply plus every mint. That is why the third mutant needs setRole.

**Not covered:** a TIP-1060 credit minted when a general op empties a balance (the token's counter would be one more additive cell, read at settlement), fee routes through the AMM, keys deeper than depth 1, contract calls, and any kernel.

