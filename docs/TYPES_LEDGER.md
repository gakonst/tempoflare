# Types that pay: the ledger

Each row is a type or constraint that is on by default (no annotation needed
to get its check), the bug classes it removes, the real bugs it now rejects
at compile time (tests/bugrev cases), what it costs or saves at run time,
and the commit that landed it. Rows are ranked by bugs caught, then by
performance delta. A feature that did not pay stays here with why.

Measured on main 1c59b52a (2026-11-30, scripts/meter.sh): 97.9% of src-tl
function lines checked, 2.1% @trusted (1,110 functions), 0 @legacy;
deterministic 5.8% of function lines (node/ 0.8%). Units and sealed types
are applied only to transaction application and gas in exec/; enums in six
files; 44 sessions.

How a row is proven:

- (a) bugrev: each corpus bug put back into the real tree fails to compile,
  with its error number on the bug's line (tests/bugrev/NAME.rev).
- (b) cost: the follower and validator ELFs are byte-identical with and
  without the feature (checker-only features), or an N>=3 interleaved A/B
  on the clock-gated m4-metal-large (xe_kern, replay, and 150k-offered node
  TPS with the full validator's verify all_ok).
- (c) bash scripts/test.sh and sh scripts/scorecard.sh --check pass.

Editing this file: add rows to their table and sections above the last line,
`<!-- end: docs/TYPES_LEDGER.md; ... -->`, which stays last.
scripts/lint-tree.sh (core group) fails a file with lines after its end
line, and `sh scripts/lint-tree.sh --fix` moves them above it.

## Meters

scripts/meter.sh ends with one block, `meters:`, a line a meter: its
value, its ratchet, ok or FAIL. A lane adds its meter as a file of its own,
`scripts/meter.d/NAME.sh`, which prints one line `meter NAME VALUE UNIT
[NOTE]` (it may read `$METER_DIR/raw`, tlc meter0's output for every
metered file), and its ratchet as one line in docs/ARCHITECTURE.md, in its
feature's section: `<Words> ratchet: NAME >= N ...` (or `<= N`). Neither
touches another lane's lines; `--check` fails a meter past its ratchet, a meter
without one, and a ratchet without a meter. Today: deterministic (det.sh),
trusted, trusted_lines (trusted.sh), intrinsics (intrinsics.sh), bugrev
and corpus_open (corpus.sh), specs_proven and specs_escaped (specs.sh).

CI: the light gate (.github/workflows/light-gate.yml, non-blocking) runs
`meter.sh --check`, `scorecard.sh --check` and `lint-tree.sh` in one job
and bugrev in six shards on every push to main and every pull request; a
newer push to a pull request cancels its running run, and on main the
running run finishes while a newer push replaces only the queued one. The shards split
the cases by measured time (tests/bugrev/weights.txt; each case's
"time bugrev/NAME Ns" line, with free disk, memory and processes before
and after it), keep the big state suites one per shard, and run a solo
case (bugrev/d3_vpx_churn: five disk3 validators) alone after the
shard's four lanes. Main's first green run, d28a4d16 (ubuntu-latest,
run 46481348993): checks 5m12s, bugrev 1/6 3m48s, 2/6 3m25s, 3/6 3m08s,
4/6 2m35s, 5/6 2m52s, 6/6 3m07s (at fc1e2ff0, before the stale cases were
re-pointed: checks 5m02s, 1/6 4m23s, 2/6 4m08s, 3/6 3m22s, 4/6 4m51s,
5/6 3m44s, 6/6 2m42s)
(the first main run, cf8f0d41, took 18m47s in its longest shard).
bugrev/d3_vpx_churn took 37s alone and bugrev/d3h_owner_wipe 28s.

## Ledger

| rank | feature (default-on) | bug classes killed | bugs caught (bugrev) | perf delta | meter | commit |
|---|---|---|---|---|---|---|
| 3 | domain units on by default: rt.tl declares them once for every program; record fields typed at their offsets (field K: U); offsets and lengths as an affine pair; a masked or remaindered unit is narrowed, and a narrowed equality or order decides nothing alone (147); every domain-named global, parameter and result in node/, exec/, store/, xe/, consensus/, net/ has a unit or a counted escape (148, meter --check) | one quantity used as another (gas, amounts, block number, view, epoch, nonce, seconds vs ms, offset vs length, hash vs root vs storage root, chain id); a narrowed counter taken for the full one; a per-epoch number ordered across epochs | 2: bugrev/r3_close8_wrap (1812e072, error 147 at store/r3.tl r3_heat), bugrev/vg_view_epoch (42062a1a, error 147 at node/val_glue.tl vg_spec_want); tests/units: 8 reject_ and 5 ok_ cases | 0: checker and annotations only; follower and validator (full, xe, disk3, pipelined) ELFs byte-identical before and after | typed 1,092 of 1,353 domain-named declarations (80.7%, from 59 / 4.4% on main 24f49b627), 261 escaped, 0 untyped; 47 field declarations; ratchets units_typed >= 1092, units_untyped <= 0 (scripts/meter.d/units.sh) | 9c96a0f7b, 75e63a477, 8349b1829 |
| - | halts are counted sites: a call of exit, a raw exit syscall or a `fn ... -> !` is a halt site, `@total`/`@consensus` cannot halt (224) without `@halts(reason)`, every never-returning function says `-> !` (225), checked in the meter means no trap and no halt | a halt standing in for a proof (a guard that calls rt_fatal makes the index after it proven), hidden halt primitives, a checked share that counted halting code | bugrev/pool_al_halt (224 at node/rpc_pool.tl:574), bugrev/zone_region_halt (input-facing halt ratchet); tests/safety reject_total_halt (224), reject_halt_untyped (225) | 0: follower, follower (full), validator, validator (xe) ELFs byte-identical | checked 60.9% (from 97.9%), halts 37.0% (5,110 functions, 9,808 sites); Halt ratchet: halts_input <= 4614 | [#798](https://github.com/tempoxyz/tempolang/pull/798) 2bf9a002 |
| 1 | validated tokens and typestate across the tx and block lifecycle (sealed values only their validator mints, session tokens, minted units, `@effect` and `@after` edges in node/, exec/, xe/, store/, consensus/ and the follower), with two compiler rules on by default: must-use error results (237: an enum result whose first variant is Ok, dropped or tested `== Ok` with a fall-through branch; `@ignore("why")` escapes, counted) and success-coded sealed types (`sealed N = f == K;`, for validators whose success is 0) | a step skipped, reordered or reused on the tx and block path: a header, transaction or sender used before its check; a block counted verified without its state root compared (or with a deferred root that settled bad); xe's head facts published before the gas table; the 0x76 journal opened without its chain and intrinsic checks; a lost or fallen-through error result; datadir open, merge and certificate forward out of order; a block executed or made the finalized tip off its finalization chain; a block executed or sealed outside the Build steps | 5 corpus bugs: bugrev/tx_root_fallthrough (#782, 237 at node/import.tl imp_body), xe_gas_unset_8208 (8208c413, 116 at xe/xe_in.tl xin_facts_gas), allok_root_mismatch (#872, 116 at drivers/node_follow.tl fol_all_ok), allok_deferred_root (#912, 124 at node_follow.tl root_settle), aa_chain_ignored_145 (#145, 116 at node/handler.tl hd_tx_open); 14 planted (preventive): vt_apply_unlinked, vt_tip_unlinked, sx_verify_no_gap, v2m_adopt_running, v2m_tt_clean_early, v2w_recover_unopened, v2m_fork_ahead, v2g_adopt_first, d3c_open_unopened, d3x_open_early, cct_got_unverified, ts_millis_unchecked, fw_sender_unchecked, xe_x4_take_unposted | 0 on the validator's hot paths: validator ELFs (plain, PIPE_PROPOSE=1, xe, disk3) byte-identical except #904 (xe validator text +108 bytes, once per intake drain) and #871 (the header check split into imp_ts_ok and imp_header_limits, once per block; val_full ok); the follower changed by intent in #872 and #912 (all_ok excludes a bad compared or deferred root) | lifecycle 44 -> 75 functions typed of docs/lifecycle.list (87 -> 118 listed; sessions 37 -> 38, sealed 13 -> 21, minted 15 -> 19; ratchet lifecycle >= 75); result_ignores <= 31 (scripts/meter.d/ignores.sh) | 6501083c (#866), b3a3cb23 (#870), 7859d42d (#881), 1a9fc36f (#872), 809f2939 (#905), 2f900c92 (#887), 547f93c6 (#904), f8f7f5b8 (#871), 530df8bd (#882), 600fa155 (#912), bf49bb32 (#911), cf2c0ae0 (#868), ba4f41c5 (#920) |
| 6 | enums and exhaustive match for kinds; forks as types: Fork and the hardfork ordinal Hardfork are gated enums compared, matched or cast only in exec/gas.tl through its @expand predicates and in their gate lists' functions (161); a kind family's const compared as a number outside its enum is 160 (@kinds("why") escapes, counted) | a fork gate that compares the fork counter with a number, an ordinal or another kind (161, 82); a fork for a block made anywhere but the chainspec reader (a cast or ordinal outside Hardfork's gate list: imp_hf_at, imp_init, na_tempo); a lossy gate on a folded variant (89); kinds compared as numbers, so a kind of one family passed where another is meant (160, 82) | no new corpus rejections: of the 9 wrong-fork-gate rows, 7 are missing gates or decoding modes (np_abi_ok and 89 already reject them), ba7b200d is 163 at its own site (133f42fd), #674's caller mapping is gone; typing the ordinal separated it from Fork in the proposer's fee classes and xe's pipeline (numerically equal from T0 on, no block ran differently) | 0: validator (full, xe, disk3, pipelined) and follower ELFs byte-identical to main (predicates expand in place; a cast of a primary emits it bare) | raw_forks 372 to 0; enum_share 8.9% to 97.6% (3,261 of 3,339 kind comparisons); raw_kinds 356 to 78 (IfRes #816, JsTok/JNode #821); enum-typed parameters and returns 24 to 764; kinds_escapes 55 to 10; builtin_scheds 6 | 4f08a4e7, 133f42fd, b49a7924, 5af7cf5f |
| 5 | determinism by default in node/, exec/, store/, xe/ (every file there carries `@deterministic;` or `@nondeterministic("why");`, the meter enforces it; escapes per function, counted) | a syscall, clock, randomness, environment, process or shared-memory call, address arithmetic or indirect call reaching consensus code other than through a declared world seam (200-205, 209); keyed-table iteration order outside folds (206-208) | none: no fixed corpus bug is of these classes on its line (the nondeterminism fixes were fork and shared-memory races, which the rule sees only at the fork, now seams or escapes; see HILLCLIMB.md "Default on") | 0: annotation-only, the validator (7 configurations), follower, offline builder and 151 programs byte-identical | deterministic 25,372 -> 210,584 function lines (5.8% -> 48.1%); node 0.8% -> 96.6%, exec 0 -> 75.3% (98.4% without drivers/), store 0 -> 64.3% (95.3%), xe 0 -> 85.5% (99.1%); escapes: 51 functions, 4,225 lines with net/p2p_fetch.tl; 0 unmarked files | f6ef3a61 (#794) |
| 4 | zero @trusted: regions and ownership for shared memory, arenas and mmap results (trusted base; classes below) | in progress | | | 1,106 @trusted functions, 8,878 lines; ratchet a5a99cf2 | a5a99cf2 |
| 7 | state-transition specs in the node path: every function in node/, exec/, xe/ that writes a nonce, balance or supply cell (a `@cell` global or primitive) states its effect on it in an `@ensures` proven at every build (130) or carries a counted `@unspecced("why")` (139, tl0c/specs.tl); `@ensures` names array elements (`g[x]`, `old(g[x]) +/- K`, cell facts); the node-linked ledger specs (`*_node.tl`) state conservation and per-op effects that check.tl proves; gas, lane and fork-lookup clauses on the block path | a cell write whose effect nobody stated or checked; a setter that writes the wrong value or element (130); a per-block reset or a refused charge left out (130); a lookup that writes the schedule it reads (131); on the node-linked specs, a dropped supply or LP debit, a credit to the wrong cell, a cap below supply (error[ensures], error[invariant]) | no fixed corpus bug of these classes newly rejected (the class rows are rejected already: #670, #674 error[ensures]; #676 units; #141 90; #49 112); 14 planted: bugrev/sx_set_nonce_plus1, acct_set_nonce_index (130 at exec/state.tl), sysgas_used_kept, lanes_incentive_kept, gas_fits_over, lanes_section_back, ev_use_wrap (130), hf_at_schedule_write (131); 3 on the exec journal: jr_push_no_bump, tx_end_journal_kept (130), jr_revert_gone_store (131); 3 on copies and ratchets: jr_push_copy_kept, build_retry_gas_kept, lane_max_lowered (130); 15 node-spec mutants (tests/oracle/mutants.txt "-node-") rejected by tlc check that main accepted; tests/safety ok_ensures_cell, ok_cell_specs, ok_cell_elem, reject_ensures_cell_{value,index,after,call,term}, reject_cell_unspecced | 0: checker and spec clauses only; validator (full, pipelined, xe, disk3) and follower ELFs byte-identical before and after each change, generated pc_lg_* modules byte-identical; check0 on the validator 21-24 s both ways (noise on a shared host) | specs_proven 2 of 37 hand-written cell writers (5.4%: acct_set_nonce, sx_set_nonce), specs_escaped 35, 1 generated (tlg_tip20_core_put); 38 writers over the node builds (nonce 31, balance 9, supply 2; node/ 21, exec/ 14, xe/ 3); ratchets specs_proven >= 2, specs_escaped <= 35 (scripts/meter.d/specs.sh) | e5321761 (#845), 1bfca7a4 (#855), 44364cf0 (#875), 3fcd8fe2 (#856), 41ccd476 (#874), 0fc6be18 (#908), 8b947b4f (#919) |
| 7 | static instruction budgets (@insns) on the xe leader's per-transaction functions as perf regression gates (proofs to speed, below) | a hot function grown past its budget (a build that adds work to a per-transaction helper does not compile) | none: no corpus bug of the class yet | 0: follower, full, xe, xe over disk3 and disk3 validator ELFs byte-identical with and without (main 1dfb654f) | speed gates 249 -> 276 of 1,261 xe/ functions; ratchet ARCHITECTURE.md "Speed-gate ratchet" | (this change) |
| 2 | bench harness refusals (default-on in scripts/engine/xe_box.sh, scripts/harness/pack.sh and the bundle front, scripts/node-build/bench.sh): a leader that roots inline, a verifier that is the producer's build or root engine, tx/s from a chain that did not import all_ok | harness config drift, self-verification, unverified results | 4 regressions (tests/harness/guards.sh: harness/inline_root, self_verify, bench_self, unverified) for 4 corpus incidents | none: scripts only (the validator ELF is byte-identical) | corpus_open, bugrev | this change |
| - | static allocation on the block path: `@run`'s reach is the default over every block-path entry (build, execute, seal, root, finalize, import, worker loops); what it still lets allocate is metered (check0 `lazy` / `runalloc` lines) | allocation, mapping, buffer growth and first-touch faults on the block path | 3 (61): bugrev/r3_restart_jit, v2f_tables_first_use, r3s_proc_nr | 0: follower and validator ELFs byte-identical (checker and attributes only) | 35 block-path functions that may allocate (ratchet; to 0) | this push |

## Static allocation on the block path

Owner: the "perf: static allocation on the block path" lane (also holds
the run-phase allocation property the "verify: memory bounds, no
run-phase allocation, constant time" lane handed over; memory high-water
bounds and constant time stay there).

The meter (docs/ARCHITECTURE.md, "Static allocation on the block path";
scripts/meter.d/static_alloc.sh "meter static_alloc N", ratchet to 0): `@run`'s reach is the default over the block path's entries, and
check0 lists every function in it that still allocates: `once` (an
`@once` region), `first` (a first-use block at the top of its function),
`grow` (a high-water block), `map` (a MAP_FIXED or transient mapping),
`direct` (a `@run(report)` entry reaches a plain allocation). `once` and
`first` sites go away when the run-phase entries that reach them are
`@after(I)` an `@init` function that calls them, or when main's startup
prefix surely calls them before the first statement that may reach the
entry (check0 lists them `warm`, and `prefix R line L` shows where each
entry's prefix ends), or when the buffer becomes a startup region; `grow`, `map` and
`direct` need the buffer sized at startup.

On e0265fd8 the meter reads 222 (36 warm sites left out). By file at
fa3e71b5, before the warm rules (232 functions; kinds), with the lane that
owns the fix:

| files | functions | kinds | owner |
|---|---|---|---|
| node/pc_lg_*.tl, node/pc_*.tl (precompile ledger programs: gen0's `P_ws()` words, allocated on first call) | 93 | once 93 | this lane: one gen0 template change (the words as a startup region or a static array) regenerates every module |
| xe/xe_x3.tl, xe/xe_nb.tl, xe/xe_idx.tl, xe/xe_pipe.tl, xe/xe_src.tl, xe/xe_x4.tl, xe/xe_shadow.tl, xe/xe_sys.tl | 33 | first 29, once 3, direct 1 (`xo_jit_init`) | xe allocation and layout (xe_mem's plan) |
| node/handler.tl, handler_ft.tl, handler_par_tail.tl, handler_key.tl, exec/*.tl | 38 | first 21, once 12, grow 7 | execution (W5) |
| node/import.tl, propose.tl, voter.tl, val_glue.tl, mempool.tl, state_full.tl, dkg.tl, iface.tl, rlp.tl, sighash.tl | 31 | first 7, once 15, grow 9 | node pipeline (this lane for the buffers, W4 intake for the mempool) |
| node/rpc*.tl | 13 | first 5, once 6, grow 2 | RPC / front (W4) |
| node/hex.tl (`nd_alloc`, `nd_mmap`, `nd_mmap_shared`, reached from front-worker and intake first-use inits behind flag guards the checker does not recognize: pl_init, rc_init, rjc_init, rw_init, ro_init, pl_ix_init, rjm_init) | 3 | direct 3 | RPC / front (W4): make the inits startup calls |
| store/r3.tl, state_r3.tl, state.tl, mpt.tl, mpt_mem.tl | 8 | once 3, first 1, grow 1, map 2, direct 1 (`mpt_block` under the speculative build) | r3 roots (W2 / xe ROOTS) |
| net/resolver.tl (`rv_sy_alloc`, `rv_dv_alloc`), peers.tl, dpeers.tl, devp2p.tl, crypto/aes_ctr.tl, keccak_stream.tl (`ax_new`, `kx_new` per devp2p handshake) | 7 | direct 4, grow 2, once 1 | network (W6) |
| consensus/*.tl, crypto/*_jit.tl | 6 | once 4, grow 1, first 1 | consensus / crypto |

What the checker cannot see, from reading the bench node's code (FULL_R3=1
STATE_FILES=xe, 150k offered, ~240 blocks of ~30k tx in a 60 s cold phase):
first-touch faults of bump pointers over lazily faulted mappings and
copy-on-write after the startup forks. Ranked by expected faults per block:

| source | process | faults per block (est.) | fix | owner / status |
|---|---|---|---|---|
| RPC block ring (node/rpc.tl rs_mem, 6 GiB used of a 64 GiB lazy map, bumped ~16.7 MB a block, never wraps in a bench) | consensus | ~4,100 for the whole run | size from the cgroup budget and prefault before the forks | this lane, in progress |
| RPC tx-hash tables (rs_tx_key/num/idx, 3 x 96 MiB written at random) | consensus | ~40k in block 1, decaying | smaller cap, prefault at rpc_init | this lane, in progress |
| resolver block slots (rv_sbuf, 64 x 8 MiB from the lazy arena) | consensus | ~2,000 for the first 64 blocks | prefault at rv_init or fewer slots | this lane, in progress |
| vt_rx receipt ring (68 MiB per entry, mapped lazily) | consensus | ~1,300 for the first 4 blocks | map and prefault at vt_init | this lane, in progress |
| xe kernel ring and expiries (xe_m, 312 MiB) and x3 per-slot tables | leader | ~500 for the first ~100 blocks | xe_mem's plan or prefault at xe_init / x3_init | this lane with xe allocation and layout |
| admission's seam caches (xsn_seen0/mp0/bal0, 80 MiB shared, not attached in the child) | admission | ~20k over the first 5-10 blocks | populate in the child | this lane with xe allocation and layout |
| r3 worker node pools (r3_pw bump, 32 MiB MADV_POPULATE_WRITE on the apply path per crossing) | r3 workers | ~1,100-1,300 | populate the worker's share at r3_wsetup | xe ROOTS (pool prefaulting) |
| copy-on-write of the leader's globals and arena after the startup forks (and after each r3 restart) | consensus | up to ~24.6k after the r3 fork | fork long-lived helpers before the leader warms state; DONTFORK per-block scratch | this lane |
| the bump arena itself (arena_alloc: one 16 GiB private map, MADV_HUGEPAGE, never populated) | all | as used | prefault the used prefix before the forks | this lane |

Didn't pay (bench box A/B, 2026-11-30, main 083e5c20, m4-metal-large
sv_jmlR571Rx0WgY in FRA, all-core clock 4,072 MHz on CPUs 0-7; xe_box.sh run
at 150k offered, the X-M4 settings TL_XE=3 TL_XE_SRC=1 TL_FULL_R3=1 TL_PAR=0
TL_WARM_BUILD=0 TL_XE_ACCTS=262144 TL_RPCW=8, MEM_CAP=24G, 3 rounds
interleaved in a shuffled order; every chain imported all_ok by the full
validator). Faults are the leader's and the whole tree's minor faults from
35 s to 90 s of the node's life (the load; psamp.py's per-thread minflt),
per block. On this box every private mapping is MADV_HUGEPAGE, so a fault
is mostly a 2 MiB page: the Hand's 4 KiB counts above overstate the cost.

| arm | landed tx/s (r1 / r2 / r3) | median | leader faults / block | all faults / block | peak RSS |
|---|---|---|---|---|---|
| main 083e5c20 | 106,622 / 107,252 / 105,740 | 106,622 | 16.6 | 18.8 | 22.2 GB |
| wip/static-alloc-prefault (8 commits) | 105,992 / 105,344 / 105,039 | 105,344 (-1.2%) | 10.8 | 13.4 | 23.3 GB |
| the same with TL_RPC_POP_MIB=3072 (run after the rounds, not interleaved) | 107,642 / 106,792 / 104,845 | 106,792 (+0.2%) | 4.9 | 7.7 | 26.5 GB |
| wip/static-alloc-pc-words (9 commits) | 105,083 / 104,265 / 106,865 | 105,083 (-1.4%) | 17.5 | 19.9 | 22.2 GB |

The prefault branch cuts the leader's faults a block by a third (by 70%
with the ring populated too), but every interleaved run of it landed below
main's median: it holds ~1.1 GB more from startup in a cgroup that already
peaks at its cap. The precompile static arrays (static_alloc 232 to 142 on
their base) are neutral to slower here, and in the layout A/B on a second
box (sv_M3BeabmLK5Lnb, scripts/bench-box/layout-ab.sh main wip-pcs, N=3,
pads 0/96/1984/2816): replay +0.53% Mgas/s (95% interval over pads
[-35.6, +267.7], noise), xe_kern -0.84% ns/tx ([-2.88, +1.44], noise).
Neither landed; both branches stay on origin. The static_alloc ratchet
stays at 222: the precompile words come back as a checker-only change (a
startup call that warms them, kind warm) rather than new code layout.

Landed, the bar being neutral-or-faster (within 1% with overlapping
ranges) for zero allocation on the block path, on the second bench box A/B
(2026-11-30, m4-metal-large sv_BDXM5E7vm0rpk in FRA, 4,072 MHz all-core,
same X-M4 settings, every chain all_ok; runs that shared the box with
another were dropped):

| arm | landed tx/s | median | change |
|---|---|---|---|
| base 192a5013 | 106,263 / 106,414 / 106,619 / 107,682 | 106,516 | |
| precompile static arrays (#820) | 107,273 / 105,637 / 107,444 (interleaved with the base); 105,348 / 104,634 / 105,389 (with the next arm) | 105,513 | -0.9%, ranges overlap |
| the same plus every startup move (#831, #833 and the exec PR) | 108,369 / 106,330 / 105,962 | 106,330 | +0.9% over the static-array runs it was interleaved with |

The startup moves raise the node tree's summed RSS by ~330 MB but not its
memory: at 100 s of the load the summed PSS is 20,524 MiB against 20,571
MiB, the leader's private dirty 11,756 against 11,807 MiB; the difference
is shared pages a child inherits untouched, counted once per child.

- #820: the precompiles' words and scratch in static arrays (222 to 132,
  20 fewer @trusted functions).
- #831: xe's first-use buffers mapped by xe_warm at the top of node_start
  (132 to 101).
- #833: the node's (nd_warm: RPC, import, glue, mempool, consensus, network
  buffers; 101 to 72; 2 fewer @trusted).
- the handler's and exec's (hd_static_init; 72 to 35).

Left, 35 functions: once 12 (JIT pages written at first use: dkg_init,
bnj_init, p384_jit_init, xjn_have; state backends sf_init, sfh_init;
r3's sr3_first; compactions st_compact_par, mm_flush_begin; x4_start,
xsv_init, rpc_fbuf), grow 11 (high-water buffers with no declared bound:
mp_add, pl_put, rpool_prefetch, vt_keep_slot, vt_keep_tip, vg_bd_keep,
oc_keep, dw_slot, node_gossip_tx, nq_ctake, r3_respawn), first 4 (a zero
pointer that doubles as a state flag: imp_kept_m, imp_kept_logs_m,
rcw_worker; r3_prod_set), map 2 (sr3_mapsh, st_shm_back), direct 6
(nd_alloc, nd_map, nd_mmap from callers outside a guard; ax_new, kx_new per
dev-p2p handshake; mpt_block).

## Zero @trusted: the trusted base

Goal: 0 @trusted functions and 0 @legacy files under src-tl. What stays
trusted moves into one counted place, never out of sight: the compiler
intrinsics whose contracts the checker assumes (one registry,
src-tl/tl0c/intrinsics.tl, one "// intrinsic NAME: contract; test: PATH"
line per intrinsic, with its table in docs/ARCHITECTURE.md), the committed
seed binary, and the kernel ABI (stated assumptions).

The ratchet (scripts/meter.sh, landed in a5a99cf2): every run prints the
@trusted functions and their function lines in all and per directory
("trusteddir") and the intrinsics in the trusted base; --check fails above
ARCHITECTURE.md's "Trusted ratchet: trusted <= F functions and <= L
function lines" and "Trusted base ratchet: intrinsics <= N" lines, and
notes when they can come down. Until the registry exists the meter counts
tl0c/lex.tl's builtins S_EXIT .. S_NW_LAST (36); once it exists it counts
the registry's "// intrinsic " lines, so an intrinsic added to replace
@trusted functions raises N there, with its reason.

At 47b1a659: 1,106 @trusted functions, 8,878 function lines (2.1%), 36
intrinsics, 0 @legacy. By directory (functions / lines): crypto 117 /
2,575, store 160 / 1,942, exec 290 / 1,263, net 108 / 655, node 129 / 666,
xe 89 / 626, consensus 117 / 544, the rest 96 / 607.

### Classes of the trusted rows and their lanes

Every row classified by its stated reason (docs/trusted_classes.tsv: file,
function, class, lane; at 47b1a659). Each class is attacked with one general
mechanism, not per-function proofs.

| class | what the reason stands for (the obligation) | regions lane | crypto lane | syscall lane | general mechanism |
|---|---|---|---|---|---|
| region_global | a global pointer is 0 or a block, mapping or shared region of known size made once; the index is checked or masked | 440 | 17 | 0 | span globals (tl0c/region.tl rg_gspans) widened: any @span(return, n) allocator, constant-expression sizes, returns after a halt never reached, regions carved from one mapping (xm_at), pointer tables, (pointer, length) global pairs |
| region_param | a pointer parameter or call result has the bytes the caller promises | 89 | 10 | 0 | the promise as a declared @span / @span(return) the checker proves at every call |
| call_unchecked | a wrapper over code that was not checked yet | 119 | 1 | 0 | none needed once the callee checks: the wrapper's own sites prove |
| hook | a seam the node or a driver defines (several definitions) | 42 | 0 | 0 | each definition checked in the build that links it |
| arena_alloc | an allocator wrapper returns a span of the arena or a mapping | 43 | 2 | 0 | arena_alloc / rt_alloc / mmap results as spans of their size argument, sums included |
| other | the rest (a gas product the caller bounds, a halting helper) | 4 | 0 | 0 | per case |
| syscall | a raw syscall the typed table does not cover | 0 | 7 | 192 | typed syscalls: each number's buffers as spans, in the intrinsic registry |
| argv | the argv intrinsic into a fixed buffer | 0 | 2 | 35 | argv typed as an intrinsic with a span |
| jit_cpu | call2 into generated code, CPU instruction stubs (fences, rdtsc, movnti) | 0 | 49 | 12 | CPU instructions as intrinsics with contracts; JIT entry points with declared effects |
| futex_atomic | a futex word or atomic protocol | 0 | 0 | 2 | a typed atomic cell intrinsic |
| crypto_core | limb and accumulator bounds the interval prover does not keep | 0 | 4 | 0 | crypto lane |
| byte_loop | hot byte or word loops over caller buffers | 0 | 16 | 0 | crypto lane |
| all | | 736 | 108 | 241 | |

After the span-global rules (tl0c/region.tl, #838) the checker proves 209 rows, which came off @trusted (found by checking each row without its @trusted in every build list (src-tl/tests/*.files, src-tl/*/sources.list) and node build that links it, then all together): region_global 159, hook 20, arena_alloc 14, region_param 8, call_unchecked 8. That leaves 853 @trusted functions, 7,413 function lines; by class (all lanes): region_global 289, syscall 197, call_unchecked 115, region_param 94, jit_cpu 61, argv 37, hook 19, crypto_core 7, byte_loop 16, arena_alloc 12, other 4, futex_atomic 2. 140 rows sit only in programs that scripts assemble outside the build lists and node builds (drivers/engine_admit*.tl and others) and were not tried yet. docs/trusted_classes.tsv now lists exactly the meter's rows (30 rows of functions no longer @trusted dropped, 5 new ones classified). Then 46 of the 140 rows linked only by script-built programs came off too (each checked in every program its scripts build: tests/evm/blocktest.sh, scripts/engine/admit_bench.sh, tests/evm/diff.sh, fuse.sh, build-p2p.sh, the xe and store benches, PIPE_PROPOSE builds, tests/oracle/run.sh): call_unchecked 17, region_global 26, arena_alloc 1, hook 1, region_param 1; 807 @trusted functions, 7,226 lines remain.

Lanes: "regions" is this lane (types: trusted base), the region, ownership
and "other" classes outside crypto/; "crypto" is "trusted: crypto cores and
byte loops" (every row in crypto/, and byte loops and arithmetic cores
anywhere); "syscall" is "trusted: syscall and CPU intrinsics" (raw
syscalls, argv, JIT stubs, CPU instructions, futex words), which owns the
intrinsic registry. A lane that lands a mechanism updates its counts here.

## Proofs to speed

What a proof makes safe to delete or skip, one row per optimization, kept
whether or not it paid. A/B: N>=3 interleaved, layout-randomized
(scripts/bench-box/layout-ab.sh) on the clock-gated m4-metal-large, with
median, spread, N, server ID, MHz and commit; "not measured" until then.

| optimization | the proof it rests on | where | A/B (median, spread, N, server, MHz, commit) | verdict |
|---|---|---|---|---|
| @insns budgets on 29 per-transaction helpers of the leader (x3_rec, x3_tsp, x3_cell, x3_walk, x3_dirty, x3_kwhy, xpp_item, xpp_item_len, xpp_result, xpp_ref, xe_pf_tx, xe_pf_rec, xe_pf_ring, xsl_receipt, xsl_put_gen, xi_rec, xi_fill, xi_tokid, xk_hash, xk_same, xk_unpend, xw_release, xe_cell, xe_flg, xe_owns) and the follower (imp_sender_at, imp_tx_gaslim, imp_is_system, imp_skip_tx); xe_tx1 @insns(9600) and xe_batch @insns(50 + 9900 * n), xe_seen_fix an @event | tl0c/cost.tl's static bound at every build (lane 1's mechanism) | src-tl/xe, node/import.tl | none needed: ELFs byte-identical | landed as gates. Not gated yet: x3_hot's loop body is inline (needs a helper), x3_undo probes the uncapped seen table, x3_bal/x3_utok are bounded by their cold state read (unbounded over disk3), and the follower's exec path is unbounded through tree_check's fan-out |
| a finalized xe block's kept hashes refilled from its own records (xe_fin_hx), so the mempool removal neither decodes the block nor hashes its transactions when the next seal replaced the pool's kept hashes (26-44 of ~328 blocks a run) | the hashes are XR_HASH, the front worker's keccak of the bytes the block holds, read from refs the leader still owns (xe_fin_keep until xe_fin_poll). The RPC store's half (one decode, kept hashes) landed as #789 from the redundant-work lane | node/voter.tl vt_fin_ovl, xe/xe_pipe.tl xe_fin_hx | bench box sv_3xMV0xD3K0mQp (m4-metal-large, AMS, EPYC 9254, cores 0-7 at 4,060 MHz), main 083e5c20 vs e403a7a4, xe_box.sh at 150k offered, 6 rounds rotating the order (N=6): landed 107,851 -> 108,056 tx/s median (+0.19%, paired CI [-1,458, +1,876], noise); finalize on L 0.86 -> 0.79 us/tx (CI of the difference [-0.122, -0.025]); L's CPU 5.31 -> 5.23 us/tx (CI [-0.112, -0.012]); every chain verified all_ok by the full validator (12/12). Replay (layout-ab.sh, 4 pads, N=3): 22,378 -> 22,408 Mgas/s, +0.13%, CI [-86, +146], noise. xe_kern: its binary is byte-identical (none of its files changed) | landed: L does 1.2% less work a transaction; tx/s unchanged, since L is about 58% busy at this load and does not bound it. The redundant-work lane was told here |
| typestate erasing runtime state flags on the leader | sessions (tl0c/session.tl) | xe_src_rec/xm_at (8-15 calls a transaction, 3-6 cycles each), xq_at/xq_slot, xsa_st, xsn_ready, xpp_buf == 0 | not measured: about 60-140 cycles a transaction in all by the source and @insns (0.2-0.5% of L) | did not pay: the real cost at those sites is call overhead and repeated address work, which hoisting or inlining removes without a type; worth sessions for bugs (x3/x4 phase flags), not cycles |
| no-alias facts keeping globals and span words in registers | @modifies (scalar globals have no address, so only g = e writes one; across calls the callee's checked list) | x3_prep (141 global loads, 58 reloads with no call between), x3_walk, xk_cell's probe loop, xe_tx's replay hash read twice | prototype only (static): x3_prep 2,466 -> 2,507 instructions, stack loads 60 -> 109; ELF +98 KB | did not pay: tl0 locals have no address and allocated registers are callee-saved, so aliasing costs only L1-hit reloads, about 15-25 cycles a transaction; a key pays only when lane 5 gives it a register. Left to lanes 2 and 5 |
| parallel execution without runtime conflict checks from disjoint footprints | det.tl determinism plus footprint soundness | none on L: the hot segment runs serially on xe_kern with no conflict check; checks exist only in TL_PAR's committer (dropped Nov 27) and xe_par_block's phase M (semantic bounds, not read/write conflicts) | not measured: nothing to remove on L | not pursued: the site is the general segment's future footprint scheduler (xe_fp.tl's xfp_rec_first/xfp_kid, between xpp_fp and xpp_exec_once), and the proof it needs is footprint soundness (every access inside P_fp(calldata)), not determinism |

## Perf: redundant work pruned

Each row is a decode, hash, copy, syscall or recovery done more than once per transaction or per block on the
block path, how it was counted, what replaced it, and its A/B on the clock-gated m4-metal-large (N=3
interleaved, every chain imported all_ok by the full validator). A change that measured no faster stays here as
didn't-pay, with its numbers.

| duplicate | counted (before -> after) | A/B (bench box, N=3) | verdict | commit |
|---|---|---|---|---|
| xe leader's finalize: the RPC store decoded each finalized block twice and re-encoded and keccaked every transaction, though the seal kept the hashes (node/rpc.tl rpc_after_block) | per block, lone xe validator: decodes 2 -> 1 (lazy: transactions as their bytes, a 0x76 decoded only for a fee payer), tx hashes 350/350 -> 0 (copied from mp_hx) | L CPU 7.18-7.56 -> 5.25-5.76 us/tx; finalize 2.80-3.25 -> 0.81-0.84; landed at TL_XE_FULL=1 111,450-112,526 -> 116,019-116,843 (+4.6%); at the default cadence 102,392-114,878 -> 102,886-105,295, paced (docs/REAL_STATE.md, "the RPC store's finalize work pruned") | pays | 2735524c (#789) |
| full validator importing a final block (the verify replay, catch-up): ovl_open, execute, ovl_seal, ovl_open again, ovl_commit, then the block copied to the tip (node/voter.tl vt_fin_ovl) | per final block: overlay opens 2 -> 1, seals 1 -> 0, commits 1 -> 0, tip copies 1 -> 0 (tests/node/val_full catch-up and store replay, 200 blocks) | one stored 358-block chain (7.2M tx) replayed by main dc9da2e0 vs head full bundles, interleaved: 126 / 127 / 126 s against 126 / 127 / 125 s, all_ok | didn't-pay: execution dominates the replay (branch perf/verify-final-no-overlay, 10482be9, not landed) | |
| disk3 seal: pr_seal decoded every transaction of the block pr_block had just built from the transactions pr_build decoded (node/propose.tl) | dec_tx calls inside pr_seal over 15 seals: 3,600 -> 0 (tests/node/pipe_devnet STEPS='1 2', disk3); local timer 192-197 -> 13-15 ns/tx | m4-metal-large AMS, 4,060 MHz, 150k offered, bloat1gf, main 083e5c20 vs head at text pads 0/1024/2048, N=3: P seal 1.93-1.94 -> 1.60-1.63 us/tx, build 15.30-15.49 -> 14.87-15.18 us/tx, landed 47,049 / 48,086 / 48,301 -> 49,873 / 48,633 / 48,278; every chain replayed all_ok by disk3's replayer of the other arm's build (VERIFY_SELF=1: disk3 has no second root engine) | pays | 00a40800 (#807) |
| xe leader's finalize, blocks proposed back to back (TL_XE_FULL=1): the pool keeps one block's hashes (mp_hx), the next seal took the slot, so vt_fin_ovl decoded the block again and mp_txh rehashed every transaction (node/voter.tl) | finalizations that decoded: 249 of 371 at TL_XE_FULL=1, 42 of 329 at the default cadence (counter build, bench, 150k); after: 257-263 of 374 per run filled from the sealed block's refs (XP fhx=) | m4-metal-large AMS (sv_zrPm0d4860KOw), 4,060 MHz, 150k offered, TL_XE_FULL=1, main 4b98620e vs head at text pads 0/1024/2048, N=3: L CPU 5.71-5.76 -> 5.29-5.34 us/tx, finalize 1.61-1.66 -> 1.15-1.16 us/tx, landed 115,371-115,518 -> 115,689-116,254 (L 70-75% busy: not the bound); every chain all_ok by the full validator | pays | 3dea43ab (#783; measured here on 3c8f3561, the same mechanism, closed as #815) |
| xe leader: a seen put per admitted tx at seal (xin_lsealed -> xsn_kv_put) though admission's process holds the record, and a balance refresh per finalized ref (xin_lref) that looked up the sender's index and keccaked its balances key though the record carries both (xe/xe_in.tl) | lone xe validator under lat_send, 2,000 requests: leader seen puts 2,049 -> 0 (admission's 0 -> 2,049), refresh lookups and keccaks 2,049 -> 0 each | m4-metal-large FRA (sv_lnow0OkGo09x1), 4,058-4,060 MHz, 150k, TL_XE_FULL=1, main 04b55323 vs head at pads 0/1024/2048, N=3: L CPU 5.28 / 5.22 / 5.18 -> 5.15 / 5.12 / 5.17 us/tx (mean -0.08), landed 115,715 / 116,642 / 116,944 -> 116,909 / 117,497 / 117,023 (+0.6%); every chain all_ok by the full validator, main's round 1 by Rust 1.19.0 too | pays (small) | 72e6685d (#824) |
| xe leader: x3 hashed the ring slot key per position and the evicted hash's seen key again every ring round (xe/xe_x3.tl x3_keys, x3_ring_need) | ~2 keccaks per hot tx removed in steady state, after the first ring round (3M tx) | same run: L CPU 5.14 / 5.08 / 5.14 -> 5.09 / 5.10 / 5.01 (mean -0.05, one pair +0.02), landed 135,690 / 139,524 / 137,261 -> 136,027 / 135,309 / 138,116; all chains all_ok | didn't-pay: within noise (branch perf/x3-keys-precomputed-r, e2d8bd0e) | |
| xe leader's receipts root by the generic mpt (insert, then mpt_leaves re-encodes every leaf) though xe_seal's ordered trie builds the same root bottom-up in keccak256_many batches (node/import.tl, xe/xe_pipe.tl xe_rroot) | builder, root only, 5 interleaved runs: 555 -> 398 ns/tx median | m4-metal-large AMS (sv_ZWr75ZBEJ5A91), 4,060 MHz, 150k, TL_XE_FULL=1, main a2d472ce vs head at pads 0/1024/2048, N=3 (one 5-arm run): L CPU 5.17 / 5.23 / 5.19 -> 4.92 / 4.92 / 4.88 us/tx, landed 137,421 / 137,243 / 136,952 -> 138,172 / 139,249 / 139,419; every chain all_ok by the full validator | pays | b4ee0d49 (#873) |
| receipt-log encoding on L at TL_XE_FULL=1: 4.4 dictionary lookups per list (one-entry address and per-topic caches thrashed between token, fee token, recipient and fee manager) and a full RLP walk of every transfer list (node/rpc_logz.tl) | lookups per list 4.37 -> 1.62 (synthetic 27k-list block), 2.0 -> 1.0 (live); lz_pend_step 3,460 -> 2,368 cycles per list; encoded bytes identical | same run: L CPU 5.17 / 5.23 / 5.19 -> 4.99 / 4.98 / 4.96 (the third touched the 24 GiB cap; rerun 5.10), finalize 1.12-1.15 -> 0.98-1.00 us/tx, landed 139,009 / 138,750 / 139,485 (rerun 137,638) | pays | 04847c81 (#878) |
| a sealed block's writes undone at its seal and applied again at the next open, and (once kept applied) admission's token-policy refresh putting the whole head back once a block because two overlays were applied (node/state_full.tl, node/voter.tl, xe/xe_pipe.tl) | sf_put 3.7 + 3.7 per tx -> 0 at seal and open (builder); lone validator at TL_XE_FULL=1: head put-backs 23 -> 0, sf_put 10.8 -> 5.3 per tx | same run: L CPU 5.17 / 5.23 / 5.19 -> 5.05 / 5.05 / 5.09, seal 0.87-0.88 -> 0.61-0.62 us/tx, landed 137,482 / 138,694 / 137,281 | pays (supersedes the 739781a3 didn't-pay row) | 954cc9d7 (#895) |
| x3_ring_need's lookup of each held ring slot's hash (a seen cell last touched a ring round earlier) unprefetched; two passes run with nothing to do (xe/xe_x3.tl) | builder with every slot held: that lookup pass 15.4k -> 12.1k us median | same run: L CPU 5.17 / 5.23 / 5.19 -> 5.13 / 5.19 / 5.16 | superseded: 7f9fcbd0 (another lane, after the A/B's base) prefetches the same cells; branch perf/x3-ring-reads not merged | |
| stacked: main before the three (a2d472ce) vs main after #873, #878, #895 (44364cf0) | | m4-metal-large AMS (sv_gXQvNeYJENzpb), 4,060 MHz, 150k, TL_XE_FULL=1, pads 0/1024/2048, N=3 interleaved (3-arm run with the row below): L CPU 5.24 / 5.21 / 5.18 -> 4.65 / 4.56 / 4.58 us/tx (-0.56 to -0.65; main's pad-0 run had perf and strace attached), seal 0.86-0.88 -> 0.60-0.61, build 4.90-5.04 -> 4.44-4.58, finalize 1.13-1.15 -> 1.26 (log encoding no longer has idle time to hide in), landed 135,832 / 137,898 / 137,998 -> 137,084 / 138,197 / 138,037; every chain all_ok by the full validator | stacked effect of the three rows above | 44364cf0 |
| x3_ring_need's ring and seen reads, skipped behind a sealed GenesisClean token (xe/xe_x3.tl; minted by x3_gclean only when the state the cache's first epoch starts on holds no NonceManager storage) | builder from genesis: ring-fill reads 160,000 -> 0, x3_rfill_us 47.7-59.7 -> 3.3-6.8 ms | same run: L CPU 4.58 / 4.58 / 4.57 vs main 4.65* / 4.56 / 4.58; the token is never minted on the bench (its genesis has no NonceManager storage, but funding blocks have used the ring before x3's first epoch), so the reads are the same (14.66M vs 14.60M) | didn't-pay as built: the check must come from the genesis, not from the state at x3's first epoch (follow-up: perf/genesis-clean-from-alloc). The branch (perf/genesis-clean-ring-skip, 8b939955) also fixes TL_XE=4's x4_covered, which took the loaded ring as exact without the property (a genesis seen entry outside the ring: its replay ran hot under TL_XE=4) | |

Found by measurement or by reading, not yet fixed (us/tx are shares of the 110k profile in docs/REAL_STATE.md
unless marked est.), for the owning lanes:

- The leader's pacer paces a faster leader longer (docs/REAL_STATE.md, above): proposing at once after a full
  block (TL_XE_FULL=1) turns L's cuts into landed tx/s. Owner: CONS (its verified A/B is in progress).
- vt_rx_save copies the block's kept senders, receipt words and logs out at seal (~10 MB a block) and
  vt_rx_load copies them back at finalize although nothing executed between (est. 0.04 + 0.04). Needs a
  generation bump in every writer of the kept buffers (import, x3, x4, the spv hand-off). Owner: this lane.
- The block bytes are copied 3-4 more times on L (vt_keep_slot, rv_store, np_build; est. 0.06-0.1).
- Fee payers and keychain key ids are recovered again at import and in the RPC store although admission
  recovered them (hints carry only the sender): one recovery, ~25 us, per sponsored or keychain transaction.
- disk3: the block store's FNV runs a byte at a time
  on the serial thread (bs_fnv); the nonce feeder refills each index ~3x; recovery workers redo admission's
  decode and keccaks (est. ~1.7, off the serial thread).
- Clock reads are raw clock_gettime syscalls (imp_now_us, sk_now_us, r3s_clock: 72 ns against 21 ns through the
  vDSO), ~23-60 per block plus 2 per store miss on disk3.

## Determinism facts for parallel execution

What the determinism rule proves about the execution functions (tl0c/det.tl
roots in node/, exec/, xe/; reach over direct calls, stopping at seams and
escapes; scripts/det-facts.py lists it for any program and function).
"Deterministic in X" means: the function and everything it reaches read no
clock, randomness, environment, process state or address bits, make no
indirect call outside a `@trusted` jit kernel, and walk no keyed table in
layout order, so its results are a function of X alone.

| function | reach | deterministic in | seams it reaches (none feed a result) |
|---|---|---|---|
| xe/xe_kern.tl `xe_tx` (one admitted TIP-20 transfer), `xe_tx1`, `xe_batch` | 19, 24, 28 functions | its four `@span` arguments only: the state mapping m (XE_BYTES), the record r (XR_SZ), the result res (XE_RES) and the write set w (XE_WSB); no global is read or written and no seam, escape or call2 is reached | none |
| node/handler.tl `hd_exec_tx` (a transaction on the generic path) | 2,958 functions | tx, env and the state globals it reads (state.tl's tables, the overlay) | profiling (exec/aot_prof.tl ap_now, ap_sys, ap_env_read), the perf map (crypto/jit_map.tl), memory hints (mm_madv), stdout (flush), the BLS jit kernels (functions of their arguments) |
| exec/evm.tl `ev_run` | 2,567 functions | the frame and state globals | the same as hd_exec_tx |
| node/import.tl `imp_execute1` (block import) | 3,527 functions | the block and state, up to its TL_PAR escapes | the above plus import timing (imp_now_us, cr_now), madvise and futex seams; escapes: imp_px_exec, imp_px_start, imp_px_stop, imp_px_drop, imp_px_child_aff, st_par_hash, st_compact_par (the parallel paths: their results are checked by exec_par_commit, not by this rule) |

For the proofs-to-speed lane: two `xe_tx` calls whose r, res and w are
disjoint and whose cells of m are disjoint (the accounts and tokens their
records name) cannot affect each other through anything else, so a
schedule that proves those cells disjoint needs no run-time conflict check
for determinism; the cells of m an `xe_tx` touches are what w records. The
generic path (`hd_exec_tx`) is deterministic but its footprint is the
state globals, so it needs a footprint before it can run in parallel.

### Found while making determinism the default (for the perf lanes)

Read while classifying every seam and escape; none fixed here (this change
moves no statement):

- Raw clock_gettime syscalls (not the vDSO) on the block path, mostly for
  stats: store/v2_root.tl v2r_ns around every hash batch and twice back to
  back in v2r_part_r; store/trie_async.tl ta_write_all and ta_room, two
  reads per pipe write; store/state_r3.tl around every stream and root
  wait; node/import.tl imp_px_exec several per transaction even with
  timings off.
- A getpid syscall per call to detect a fork: store/uring.tl ur_ready per
  batch read, store/v2_wal_file.tl per sync request, node/state_full.tl
  sf_ml_commit and sf_m2on per block. A pid cached at fork or a
  wipe-on-fork page (as r3 and v3_rt use) removes them.
- /proc/self/environ is read and parsed separately by about 19 files
  (exec/aot_prof.tl maps 1 MiB for it and crypto/secp256k1_jit.tl 256 KiB,
  neither unmapped); one snapshot at start would do.
- node/rpc_workers.tl rwp_fresh forks a new generation of RPC workers every
  block (a socketpair each, a reap, three clock reads) on the follower's
  block path; node/rpc_http.tl rh_serve sets two socket timeouts per
  request rather than per connection; node/rpc_fw.tl fw_put and fw_send
  poll up to 5 s for one slow client inside the front worker's loop, which
  stalls every connection on that worker.
- node/import.tl imp_px_lanes and imp_px_child_aff spin on a sibling's
  sender header (load8(h + 52) == 0) with no dead-worker check, so a worker
  that dies before publishing leaves the others spinning until the
  committer's timeout; ten inline sched_yield calls there and in fpx.tl and
  propose.tl could use node/hex.tl's nd_yield seam (most of this change's
  escapes would then be seams).
- Poll loops of a 0.2 ms nanosleep and a clock read, up to 1e8 iterations,
  where a futex wait on the child's word would do: node/propose.tl
  pr_fx_take and the rcw job word, node/val_glue.tl's same pattern.
- Hard-coded and inconsistent worker counts: node/fpx.tl loops bounded by
  64 while PX_MAXW is 16; store/v2_root.tl V2R_DEF = 8, store/state.tl
  ST_PAR_MAX = 64, store/trie_async.tl PV_MAXW = 64.

## Domain units: what did not pay yet

- About 110 escapes are real offsets, lengths, gas or times left u64 because
  tl0c's inliner folds a constant argument only into a parameter spelled u64
  (tl0c/gen.tl il_pu64) and never inlines a function with a typed let, so a
  unit there changes the ELF. Treating a unit as u64 in both places would
  make every annotation erasable, but it changes 9 functions of today's
  validator (they shrink by 679 bytes: already-typed callees start folding),
  so it needs its own interleaved A/B before it lands; it then turns those
  escapes into units.
- View stays a plain unit in rt.tl: making it the narrowed low half of an
  (epoch, view) position would put 147 on every view comparison in
  consensus/, which runs within one epoch. node/val_glue.tl's speculative
  builds use their own narrowed VgView, so consensus' sx_hook_view crosses
  into it as an escaped plain value.
- r3_hot's copy of the close-number compare stays untyped: naming its
  narrowed value needs a new local, which moves registers in three ELFs.
- A count times a per-item gas reads as the count's unit (Len), not Gas;
  those few products go through a plain let.


## Units lane: findings handed off

Read while typing node/, exec/, store/, xe/, consensus/ and net/ (function
names; lines at 47b1a659). Not fixed here: the units change no code.

- perf, prune redundant work: net/sock.tl sk_now_us/sk_now_ms read the clock
  with a raw clock_gettime syscall, not the vDSO, so each of the ~56 clock
  reads in net/ and consensus/ is a syscall (np_poll every poll, pf_pump
  every turn); node/pr_bp.tl calls nd_getpid (a raw getpid) in pb_emit,
  pb_close, pb_sp_lead, pb_sp_skip and pb_fx_pump, the last from every idle
  loop; xe/xe_pipe.tl xg_propose reads imp_now_ms 4-5 times a proposal, and
  the fork and base fee are worked out twice a block (xe_x3.tl x3_hot and
  x3_blk, then xe_pipe.tl xpp_header); xe_pipe.tl's block writer visits
  every ref twice (xpp_item_len, then xpp_item), repeating xe_src_rec,
  xr_raw_len and the RLP header lengths; consensus/certs.tl cct_try encodes
  a certificate, decodes it back to verify it, and cct_drain decodes the
  same bytes again; xe_seal.tl recomputes all three bloom lookups of a
  receipt when one misses.
- perf, static allocation on the block path: node/witness.tl wt_trie
  allocates and copies 32 bytes on every trie open, every storage-trie open
  per account included; node/state_disk3_r3.tl d3s_bk_copy copies r3's
  bucket records one at a time (about 13 MB a 13k-transaction block, twice).
- perf, waits: node/propose.tl pr_fx_take polls the build child's state with
  a 0.2 ms nanosleep, a clock read and pb_fx_pump per turn instead of a
  futex; node/state_disk3_stx.tl d3x_build_xe spins on a full entry table
  (fuel 10^9, no sleep); net/bstore.tl's futex waits time out every 1 ms.
- enums+forks (a possible parity gap, not a unit error): the EIP-2124 fork
  id is computed and validated with wall-clock seconds (net/dpeers.tl
  fi_compute and fi_validate callers, net/p2p_fetch.tl, net/rlpx_dial.tl),
  where reth and geth use the head header's timestamp, so a node behind
  the tip would advertise timestamp forks it has not reached.
- units model: node/val_glue.tl vg_commit takes a View and the replay and
  catch-up paths pass a block number there (epoch 0, deliberate); they
  compile because the numbers are plain locals.

## Target corpus

The bugs the existing checks missed, each with its class, the lane that
owns its rule, what rejects it today, and the type or constraint that makes
it a compile error (or, for the bench harness's own bugs, a refusal by
default). A lane reads its rows here (the lane column) and fills in "rule
today" and "regression" as its rules land; the regression is the case that
puts the real bug back and shows it refused (bugrev/NAME, tests/bugrev; or
harness/NAME, tests/harness/guards.sh), "-" until one exists. The first
seven rows are the named incidents; the rest are every node and harness fix
on main since 2026-11-26 (docs/BUGS.md, "Fix commits since 2026-11-26",
which also lists the compiler's own fixes and the broken tests). Keep one
row a bug, these seven columns, and "-" for an empty cell.
A lane's list is the rows with its name in the lane column; scripts/meter.sh
prints "corpus open LANE N" for each lane with open rows (no regression
yet). The lanes are units, lifecycle, enums+forks, determinism,
trusted-base, node-specs, proofs-to-speed, perf: static allocation and
corpus+meters (the bench harness, scripts, lints and docs: every class no
other lane owns).
scripts/meter.d/corpus.sh counts the rows with no regression yet
(corpus_open, a ratchet that only falls) and the bugrev cases (bugrev).

What the incidents need from other lanes, precisely:

- units: r3's leaf header kept r3_cur & 255 (store/r3.tl r3_heat, bits
  24..31) and compared it with == to r3_cur & 255 as if it were the close
  itself (r3_heat, r3_hot), so "same close" meant "same close mod 256". The
  rule: a field narrowed from a monotonic counter is a wrapping value; ==
  against the counter needs a proven gap below 2^k, else store the full
  value or a flag (the fix's R3_H_HL). Landed as narrowed units and
  error 147 (bugrev/r3_close8_wrap).
- lifecycle: the gas table (exec/gas.tl gp_tab) is set only by
  gas_set_fork; xe/xe_in.tl xin_pub_facts read gp(GP_TX) and
  gp(GP_TX_DATA_ZERO) and published them to the front workers once the
  chain id was set, before the head's first gas_set_fork. The rule: a value
  only a setter makes is read through a token the setter returns
  (@after(gas_set_fork) on the publication). For roots ("a root can't be
  used before it is computed and checked for that block"): the r3 incident
  is not that class (the root was computed, wrongly); the verify side is the
  harness rows below.
- enums+forks: @effect(vline) covers one path; imp_init's built-in
  schedules and the drivers that drop V lines are the rest of the class
  (row 4).

| bug | fix | class | lane | rule today | rule that rejects it | regression |
|---|---|---|---|---|---|---|
| r3 hot leaf: an 8-bit close number in the leaf header (r3_cur & 255, bits 24..31) aliased closes 256 apart, so a leaf written twice in close X and next in X + 256k looked listed: its write marked no path and the close hashed a stale branch (wrong state root) | 1812e072 | narrowed counter wrap | units | refinement: @refines(r3k_ref_step, r3k_abs) on r3's slot, account, close and root steps, discharged by refck_r3 (every close against the from-scratch map, gaps 1..600), rejects it (refck_r3: REJECT close=257 what=root); run time: tests/store/r3_dst.sh wraps (canary 22); found by v2's merge self-check (exit 119), not by a verify | by type (units, landed): R3Close narrowed by & 255 is R3Cl8, a different unit from R3Close (111 against the full counter), and an equality or order of two narrowed values decides nothing alone (147) unless a conjunct decides (the fix's R3_H_HL) | bugrev/r3_close8_wrap (error 147 at store/r3.tl r3_heat), bugrev/r3_hot_close_wrap |
| a verify could call a wrong r3 root all_ok: the verifier shared the producer's r3 (bench.sh CHECK's validator ran r3 from 2211b723 to 9dfdcc94; VERIFY_STATE=disk3 replays with r3; the networked N3 runs' agreement was four validators sharing r3). The withdrawn X-M3a rows' verifier did not share it (mpt_mem), and the alias did not fire on those chains | this change (xe_box.sh, bench.sh) | harness: self-verification | corpus+meters | refused: xe_box.sh verify runs the verifier with the other root engine (TL_FULL_R3=0 for an r3 producer) and refuses one that is the producer's build or engine unless VERIFY_SELF=1 (row import_self=1); bench.sh CHECK refuses a checker with the builder's engine unless CHECK_SELF=1 | the same, by default | harness/self_verify, harness/bench_self |
| front workers staged transactions before the head's gas table was set: xin_pub_facts published gp(GP_TX) = 0 before the first gas_set_fork; the kernel trusted the admitted gas (E_GAS_SUM at import) | 8208c413 | use before set (init order) | lifecycle | refinement: @refines on xin_pub_facts and the intake steps, discharged by refck_xein (staged intrinsic gas == the node's at the head, exhaustive to depth 7: refck_xein: FAIL stage-igas tx=0 got=13000 ref=34356); run time: tests/xe/in.sh's TL_XE=3 TL_FULL_R3=1 arm | also by type (lifecycle): gp() (at least xin_pub_facts' publication) takes a GasTable token only gas_set_fork returns | bugrev/xe_gas_table_early |
| validator applied only a V line's gas override, not its forks (T15 genesis refused with E_STATE_ROOT) | ba7b200d | wrong fork gate | enums+forks | 163 at its own site: imp_init takes a SchedChain, made only by imp_sched_spec (@needs(imp_v_line): the function that calls it reads the V lines itself) or by the audited imp_sched_builtin, so node_start reading V lines with imp_v_gas stops at its imp_init (90 on imp_v_gas stays behind it). The drivers that dropped V lines (sync_bench.tl, node_snapconv.tl) read them (bugrev/sync_bench_vlines_dropped, snapconv_vlines_dropped); the ones defaulting to 1337 (node_build, engine_admit, rpc_front_check, refck_x3) call imp_sched_builtin explicitly without V lines; 6 such calls, ratcheted (builtin_scheds). Left at run time: an imp_sched_spec caller whose input has no V lines still gets the chain id's built-in (unknown ids mainnet's); refusing it changes imp_init's code and waits on a bench A/B | 133f42fd (#812) | bugrev/vline_forks_dropped |
| verifier import failures behind withdrawn tx/s: 75815a30's verify fed a 2.5 GB chain as one node input into the 256 MiB IN_CAP buffer, which truncated it (exit 62 in genesis synthesis), so 78k (468aef0b), 105.7k (4619a824) and be06ba86's rows were reported as tx/s with import_ok=0 or no import | a1b957b5; this change | capacity (verifier) + harness: unverified result | corpus+meters | verify replays the block store block by block (vg_store_replay); xe_box.sh show prints tps=UNVERIFIED:N (SELF:N, INLINE:N) for a row that did not import all_ok with an independent verifier, and run fails with its verify | the same, by default | harness/unverified |
| a bench bundle computed the root inline on the leader: xe_box.sh pack inherited FULL_R3 (build-validator.sh defaults it only for STATE_FILES=full), so the xe bundle linked store/state_r3_none.tl and the run's TL_FULL_R3=1 was ignored (LAT50's 48,177 / 67.0k rows at 4619a824 withdrawn); bench.sh's FULL_R3=1 builder likewise rooted inline after 9dfdcc94 turned TL_FULL_R3 off by default | this change (pack.sh, xe_box.sh, the front, bench.sh) | harness: config drift | corpus+meters | refused: pack.sh stamps each bundle root=r3 or mpt_mem; xe_box.sh pack defaults FULL_R3=1; run refuses an mpt_mem bundle, or a run without TL_FULL_R3=1, unless ROOT_INLINE=1 (row root_inline=1); the bundle's front refuses TL_FULL_R3=1 on an mpt_mem bundle; bench.sh runs its FULL_R3=1 builder with TL_FULL_R3=1 | the same, by default | harness/inline_root |
| a harness compared xe's chain with itself: xe_box.sh verify, tests/xe/in.sh and big.sh (REF) and bench.sh CHECK all import with tempolang's own STATE_FILES=full validator from the same checkout, sharing exec/, import.tl's genesis and fork schedule and the gas tables with the producer; Rust tempo never imported a tempolang chain | this change (xe_box.sh verify and d3run run Rust's replay, scripts/verify/rust_replay.sh) | harness: self-comparison | corpus+meters | refused for xe_box.sh rows: verify (and d3run's) replays the block store block by block in Rust tempo and writes rust_import_ok, rust_blocks, rust_first_bad and rust_field; show prints tps=N only when rust_import_ok=1 and rust_blocks equals the run's finalized height > 0, a row only tempolang's validator imported prints tps=TL_ONLY:N, and a verify without a Rust binary (or with a tempolang bundle in its place) is refused unless VERIFY_TL_ONLY=1; still partly: tests/xe/in.sh, big.sh and bench.sh CHECK import with tempolang's own validator | the same for in.sh, big.sh and bench.sh CHECK | harness/rustreplay, harness/self_verify |
| bench.sh CHECK imports a second build of the chain, not the measured one: the timed run printed RESULT, then CHECK ran node_build again with the chain printed (scripts/node-build/bench.sh, the chain run) and imported that. node_build is not deterministic run to run on the same input when sender recovery workers run (RCW > 0, as every tests/node/build_bench run): what a block takes depends on which senders the workers recovered in time, so two runs differ from block 1 on (600 accounts, 3 transfers each, RCW=1: block 1 took 1,000, 951 and 903 transactions in three runs; with RCW=0, bench.sh's default, three runs gave the same hashes), and the rebuild was not the measured chain | this change | harness: verified artifact is not the measured one | corpus+meters | refused: node_build runs once; CHECK runs it in keep mode (chain 2: each built block written raw to fd 3 outside the stage timers, printed as B and R lines after the RESULT line, nb_keep and nb_keep_dump) and imports exactly that output; CHECK refuses ("bench: CHECK refused: the chain to import is not the measured one: block N is ... in the imported chain, ... in the measured run") a kept chain whose blocks 1.. differ from the timed run's H lines, and the validator must catch up to the H lines' tip hash | the same, by default | harness/bench_chain |
| xe/xe_nst_d3.tl xn_d3h_holds decided on the expiring-nonce ring/seen tables without polling disk3's forked builder; only disk3's own miss path (d3h_answer1) polled, which x3's prefetch (xn_pf) and TL_XE_SRC=1 intake never reached, so the built tables were never adopted and every ring/seen key read hit the store on L (0.5 slot reads/tx, 3.7 us/tx). | `ce507cee` | resource lifecycle (forked builder's result never adopted) | lifecycle | none (found by bench-box log: missing 'nonce ring' line) | the builder's finished tables are a sealed token that a holds/answer query must take (poll-and-adopt) before it may decide 'not held': xn_d3h_holds @after(d3h_adopt_poll) | - |
| scripts/bench-box/layout-ab.sh exited 2 with 'no perf events' without naming the cause (kernel.perf_event_paranoid / VM without core counters). | `784da4fb` | harness: silent failure | corpus+meters | none | script rule: every non-zero exit in scripts/bench-box prints the failing precondition (preflight of perf_event_paranoid) | - |
| scripts/storage/load.sh reported only aggregate offer, hiding txgen pipelines that died or failed and leaving bench-send receipt metrics on (load_offer.py added; tests/node/load_offer). | `9fa2f636` | harness: unmeasured offer | corpus+meters | run-time test tests/node/load_offer/run.sh | script rule: a load run refuses to report tx/s unless every txgen pipeline's sent/s, died and failed are reported and the offered rate is met | - |
| commit a433e0cd8 rewrote docs/REAL_STATE.md from a truncated copy, deleting 520 lines of measured rows. | `acbe2401` | harness: truncated rewrite | corpus+meters | refused: the long docs end with an end line (<!-- end: PATH -->), and scripts/lint-tree.sh (core group, lint/tree) fails a doc whose tail is lost (harness/doc_cut) | docs gate: a commit that removes rows from docs/REAL_STATE.md (or shrinks it by >N lines) without naming them fails the gate | harness/doc_cut |
| scripts/engine/xe_box.sh verify fed the whole chain as one node input, read into node/vectors.tl's 256 MiB IN_CAP buffer; a 2.5 GB run overflowed it, cap_full truncated it and sx_validator failed 62 at genesis, so big runs could not be verified (now vg_store_replay over the kept block store). | `a1b957b5` | capacity | corpus+meters | run-time: verify now prints 'block store replay stopped at H code C'; xe_box.sh show prints tps=UNVERIFIED:N for a row whose chain did not import all_ok, and run fails with its verify (harness/unverified) | script rule: verify refuses (loudly, before running) an input larger than the validator's IN_CAP; in tl, reading into a capped buffer must return a typed Truncated result the caller must handle (dropped result) | harness/unverified |
| net/bparts.tl kept one receive stream, so a leader streaming view v+1's block (a speculative build) while v was being notarized was aborted (BP_R_NEWER) or replaced v's, and a stream's timeout ran from its last part rather than from the view's start, so streams of a not-yet-entered view timed out; now two slots (current and next view), timed from the view's start. | `25c02c54` | out-of-order / wrong state | lifecycle | run-time tests: src-tl/tests/net_bparts.tl (183 cases), tests/node/tlnet/bp.sh | typestate: a stream slot keyed by view phase (Next / Current / Ended) with timers only in Current; aborting a stream for a view the node has not entered is a compile error | - |
| node/state_disk3_xe.tl's stager staged block num with key ids (kids) freed in an earlier block, which xe may reuse for another key once the watermark passes, so staging used another key's hashes; d3e_wipes read xw_kind of ring notes xe may have released and rescanned up to 65,536 old notes. | `625a9b51` | resource lifecycle (id reuse after free) | trusted-base | run-time assert exit 95 (xk_reusable) + canary 6 in src-tl/tests/d3xe_seam.tl / tests/node/state_disk3/xe.sh; wrapped list exit 77 | trusted-base: a kid is a region-scoped handle whose lifetime ends at its free block; staging block num requires @pre(!xk_freed_before(kid, num)) proven, and ring notes are readable only inside the committed range token | - |
| fetch_live/linux.tl fl_run returned 127 silently when a helper like jq was not in PATH, and the run then exited 1 with no output. | `97b7875f` | harness: silent failure | corpus+meters | none | dropped result: fl_run's exit code must be matched (127 → named error) before the caller proceeds | - |
| store/v3_rt.tl v3t_ahash/v3t_shash was a fixed, unkeyed sum of key words times constants whose high bits reached only the sum's high bits, so keys differing only there clustered on a few dozen homes and a fill past V3T_MAXP halted (exit 95). | `f4f76c41` | capacity (unkeyed hash clustering) | determinism | run-time: tests/store/v3_rt.sh bench mode 10 (high-bit keys) | node-specs/determinism: a hash used for open addressing must be keyed by a seed drawn before fork and pinned in tests (TL_V3_RT_SEED); a probe-limit halt needs a proven distribution bound | - |
| node/rpc_pool.tl pl_qsel ran its outer quickselect loop under a fixed fuel of 4096 while its rounds are bounded only by the candidate count (up to PL_N). | `056c82f3` | unbounded cost | units | 65 (@total pl_qsel/pl_kswap: fuel may end before the condition is an unproven trap); bugrev/pool_qsel_rounds | already rejected: @total default-on for rpc_pool.tl | bugrev/pool_qsel_rounds |
| node/rpc_pool.tl pl_intrinsic walked the access list and EIP-7702 authorization list under a fixed step budget of 4096, below the counts a pool-sized transaction can carry, so intrinsic gas was undercounted for long lists. | `cfe867f9` | unbounded cost | units | 65 (@total pl_intrinsic); bugrev/pool_al_fuel | already rejected: @total default-on; gas sums with wadd/wmul | bugrev/pool_al_fuel |
| node/val_glue.tl vg_spec_run forked the next speculative build on the mempool as it stood, right after pr_fx_take's ~250 ms wait without pumping TL_SPLITVAL's ready ring, so the child built only the slice pumped since (blocks of <2,000 after full ones). Reverted on main by 398ebac3. | `123b208f` | out-of-order / wrong state | lifecycle | none on main (bugrev/spec_undrained reverted with 398ebac3) | lifecycle: vg_spec_run @after(spv_drain) — the fork takes a Drained token from draining the ready ring in the same turn | - |
| node/rpc_trace_struct.tl's struct logger set tr_over when the trace passed TR_MAXST (2,097,152) steps but never read it, so after RJ_CAP rose to 160 MiB a 50M-gas debug_traceCall returned a truncated structLogs where reth answers -32008 Response is too big. | `c639e65a` | dropped result | lifecycle | run-time tests/node/rpc: rpc_trace_call 64 and 1088, rpc_override 4086 | dropped result: a capacity-overflow flag (tr_over) written but never read is a compile error (write-only global / must-use truncation result) | - |
| With TL_XE=3 node/import.tl imp_senders held the general segment's senders at 0..g-1 while kept receipts (vt_rx_save, rpc store) are indexed by block position (hot first), so every RPC from/feePayer was a general sender, shifted, or zero; x3_after/x3_senders now remap. | `79be48d5` | index space confusion (segment index vs block position) | units | run-time: tests/node/pipe_devnet RPC_CMP=1 (rpc_cmp.sh), GROUP=xe xe_rpc run | units: distinct index types BlockPos and SegPos; indexing a BlockPos-keyed table (receipts/senders as read by the RPC) with a SegPos is a compile error without an explicit h + i conversion | - |
| node/voter.tl vt_keep_slot and vt_keep_tip replaced a buffer with an n + 64 byte one whenever a block outgrew it in a never-freeing arena, leaving every outgrown copy (+193 MiB in 53 regrowths, +117 MiB in 33 on the bench box). | `5143bacc` | capacity (arena leak by linear regrowth) | trusted-base | none | trusted-base: arena allocation from a regrow site requires the new size >= 2x old (vt_grow) or a free of the old block; a regrowth in a non-freeing arena with additive growth does not compile | - |
| store/state_r3.tl defaulted TL_FULL_R3 to 1, and past ec892527 the full node with r3 at 2 workers peaked at 27.8 GB, above the 24G scoreboard cap (OOM in 6/6 runs). | `9dfdcc94` | capacity (memory budget) | corpus+meters | TL_FULL_R3 defaults to 0; the comments and docs that still said 1 (store/state_r3.tl sr3_cfg, build-validator.sh, sources.sh, docs/engine/r3.md, docs/EXEC_ENGINE.md, bench.sh) are fixed, and a bench states its root mode (harness/inline_root, harness/bench_self) | meter rule: scoreboard bundle refuses a default that exceeds MEM_CAP peak RSS in its gate run | harness/inline_root, harness/bench_self |
| node/import.tl imp_wm_done left the workers' mailbox's latest generation whoever posted it, so a speculative child ending after the validator posted pulled the workers off the validator's build; and imp_px_exec kept napping on every record after imp_px_dall (7 naps up to 500 us each), building 73 tx/block instead of 5,119. | `c6412a3a` | resource lifecycle (+ unbounded cost) | trusted-base | run-time: bugrev/wm_stale_done, bugrev/px_wait_given_up, tests/node/build_bench (TL_WM_CANARY=1/2) | trusted-base: the workers' generation is an owned token held by its poster (pid, gen); imp_wm_done may only release a generation it owns; waits after a 'given up' state are unreachable by typestate | bugrev/wm_stale_done, bugrev/px_wait_given_up |
| node/val_glue.tl vg_spec_want/vg_co_want took vg_fed() (an M line or the RPC pool) after 87be2bab, so a lone RPC-fed validator built speculatively and tip20 fell from 34.7k to 3.6k tx/s. | `b481bc2f` | out-of-order / wrong state | lifecycle | 72: vg_spec_rpc @pre(n > 1); bugrev/spec_lone_rpc | already rejected (72) | bugrev/spec_lone_rpc |
| node/codec.tl POOL (1,048,576 slots, ~40/tx) could not hold a block past ~25k txs beside the decoded one, so rpc_after_block never stored it (getBlock null); rjc_fill measured parts with tp_sub after rj_full dropped them, halting the node (exit 99); RJ_CAP raised to reth's 160 MiB. | `1aff915a` | capacity | units | none | units: buffer capacities as constants related by a static assertion (POOL >= IMP_MAX_TX * slots per tx * 2), and rjc_fill's tp_sub @after(!rj_full) (validate before access) | - |
| xe/xe_in.tl answered a repeat of a transaction the head already included (expiring nonce taken before xe freed its pool slot) as 'already known' or by today's path instead of pl_admit's 'expiring nonce transaction already included' (-32000), unlike the reference; mempool feed limited to fewer batches a step. | `687bfccf` | reference parity | node-specs | run-time: tests/xe/in.sh repeat checks | node-specs: xe admission's answer is specified as pl_admit's (a parity property check over the admission answers enum) | - |
| node/import.tl imp_init's built-in fork schedules left T14 unscheduled, so a follower without chainspec V lines ran Moderato under T13 rules after Nov 24. | `0c91038a` | wrong fork gate | enums+forks | run-time: tests/node/fork_schedule/run.sh (against rust_tempo_v1.19.0.txt) | enums+forks: each named chain's schedule is an exhaustive table over the Fork enum (every fork must have a time or explicit Unscheduled), generated from/compared with the reference chainspec at build time | - |
| node/val_glue.tl vg_spec_want, vg_co_want and node_idle's classification were gated on mp_fd != 0 (an M-line mempool source), so RPC-fed validators (vr_on) never built speculatively (spec built/used 0/0 in every AWS stats line). | `87be2bab` | out-of-order / wrong state (wrong source gate) | enums+forks | run-time: tests/node/tlnet/rpc.sh spec built/used | enums+forks: the mempool source as an enum (MLine / RpcPool / None) matched exhaustively at each gate, instead of testing one representation (mp_fd) | - |
| node/state_disk3_xe.tl xc_undo of a range no pending block holds took the committed head as parent, so an account the rejected block destroyed was rebuilt in r3 without the pending path slots and the next block rooted wrong. | `d71f2a8e` | out-of-order / wrong state | lifecycle | run-time: tests/node/state_disk3/xe.sh (canary 4); bugrev/xe_reject_undo_tip | lifecycle: an undo takes the r3 position token of the block r3 stood on (set by d3_block_ws), never the committed head | bugrev/xe_reject_undo_tip |
| scripts/test.sh checked only jq, so missing host tools (perl, python3, xxd, curl, bc, tempo v1.18.3) made tests fail far from the cause. | `cb83d066` | harness: config drift (host prerequisites) | corpus+meters | refused: scripts/gate-preflight.sh (test.sh runs it first) names each missing host tool a group needs | the fix itself: preflight per group, default-on | harness/preflight |
| scripts/engine/loadprof breakdown.py, procprof.py, stages.py parsed every syms line with two fields as hex address + name, crashing/mis-parsing on the file's budget lines. | `46b75025` | harness: format drift | corpus+meters | none | script rule: one shared syms parser that validates the address field (or a typed syms format with a header) | - |
| xe/xe_x3.tl x3_mark/x3_set_mark stored the leader's mark in bytes 252-255 of the XR record, which are XR_SEEN_KID on a hot record and a slot on a general one (latent: chains unchanged), and marks survived ref reuse. | `f1a4ceb6` | field aliasing (record layout overlap) | trusted-base | none (chains unchanged) | trusted-base: XR records as typed layouts with per-tier fields; a raw store at an offset another field of the same tier owns is a compile error | - |
| From T14 tl's proposers sealed vt_fee_recipient (zero unless set) and node/import.tl never checked the beneficiary against the proposer's ValidatorConfigV2 fee recipient, unlike Rust tempo v1.19.0. | `a6a8a85b` | missing validation | enums+forks | 132 (@after(pr_fee_own)); bugrev/benef_unresolved, bugrev/benef_unchecked, tests/node/benef | already rejected (132) | bugrev/benef_unresolved, bugrev/benef_unchecked |
| xe/xe_adm.tl xe_adm_one took xe_aix's XAI_SLOW sentinel (below XR_NOIDX) as a valid sender index and never checked the recipient's index; a full index refused the transaction (XAD_R_IDX). | `441d577d` | missing validation (in-band sentinel) | enums+forks | run-time: drivers/xe_adm_test.tl property model, tests/xe/adm.sh canary noix | enums+forks: the index answer as an enum (Idx(n) / Slow / NoIdx) with exhaustive match; using a sentinel u64 as an index is a compile error | - |
| 43b6598d ratcheted six seam @insns budgets in node/state_disk3_xe.tl to bounds from a smaller build, so STATE_FILES=disk3 D3_XE=1 failed to compile (d3e_fill1 1167 > 1009). | `a189a6e3` | harness: config drift (budget from another build) | proofs-to-speed | 136 at compile (validator_disk3_xe scorecard build) | meter rule: a budget ratchet is accepted only after every scorecard build variant compiles | - |
| the bugrev runner copied the tree with git ls-files, so on an archive-unpacked tree every test= case failed with 'could not copy the tree'. | `86518bed` | harness: config drift (environment assumption) | corpus+meters | none | script rule: bugrev runner's copy works without git (preflight notes it) | - |
| src-tl/node/sources.sh linked mpt.tl after r3.tl in FULL_R3=1 STATE_FILES=xe builds, so mpt_sl did not inline into r3's walks and r3_mark's bound (6,584) exceeded @insns(5800) (error 136). | `4a99625e` | harness: config drift (build order) | proofs-to-speed | 136 at compile | meter rule: build source order derived from one list for every variant (no per-variant exclusion) | - |
| tests/node/state_disk/build.sh linked sys.tl only for a DRIVER override after a rebase conflict, but drivers/node_state_disk.tl (since 93a993e6) reads sys_argv, so both full and disk3 builds failed with error 65. | `d14cc23d` | harness: build list drift | corpus+meters | none (caught at run time by tests/node/state_disk3/run.sh failing to build) | build lists derived from each driver's own imports (or a gate that builds every build.sh mode on every change to a linked file); a hand-kept list that omits a file a linked driver calls is refused | - |
| scripts/engine/xe_box.sh's pack did not create the bundle's parent directory, and its import guard was [ -d datadir ], so a failed import that left an empty datadir was taken as done and every later run copied an empty datadir. | `7bca82b4` | harness: partial artifact accepted | corpus+meters | none | a script's 'already done' guard must test a completion stamp written last (or non-empty + verified), never a bare directory existence | - |
| 2bca3f18 made disk3 read node/iface.tl's if_shint and added it to every state driver except drivers/xe_nst_j.tl (which links no iface.tl), so its disk3 build stopped with error 30 (GROUP=xe xe_nst, GROUP=disk). | `fdcf3111` | harness: build list drift | corpus+meters | none (build failure at test time) | one iface declaration file linked by every state driver (no per-driver copies), or a gate that builds every driver×backend on a change to the interface | - |
| scripts/scorecard.sh cost_assumed counted the @cost lines of committed gen0 modules ("// Generated by gen0 from ..."), which are computed from the spec, as hand-written assumptions. | `a1ccd3d0` | harness: meter miscount | corpus+meters | none | the meter classifies files by provenance (generated header verified by the regen gate) before counting assumptions | - |
| xe_pipe.tl's per-transaction estimate xpp_xns learned a disk3 run's first hot block (809 tx, 11.4 s almost all the one-time ring fill read slot by slot in xe_x3.tl) as 14 ms/tx, capping every later block at 87 tx, and only blocks of PR_EST_MIN or more could lower it (111.7 tx/s); fix subtracts x3_once_us, clamps samples to 200 us/tx and batches cold fills via a prefetch seam. | `3ed3dc59` | new: one-time cost learned as per-unit rate (estimator poisoning) | units | run-time test tests/node/xe_x3 (evt, evf: no learned sample holds the ring fill) | units: a one-time duration (Once<us>) is a different unit from a per-transaction duration (us/tx) and cannot flow into the estimator; a learned sample carries @range(0, 200us/tx) | - |
| 64f93596 put an r3 call (sr3_mm_cur) directly into the @legacy file node/snap.tl, growing its line count, and the FULL_R3-only files store/state_r3.tl and xe/xe_r3p_mem.tl were linked by no counted build, so scorecard --check failed; the call moved behind sr3_img_ready (same behaviour) and the files are listed as unlinked. | `08e202f3` | harness: ratchet overrun (legacy lines / unlisted build-mode files) | corpus+meters | scorecard --check (unlinked-file and legacy_files ratchets) | already rejected by the scorecard ratchet; not a node behaviour change | - |
| xe/xe_r3p_mem.tl xpm_find loaded a branch's 16 children into the walk cache at every level instead of once per walk (xpm_kept), and its @insns/@budget bounds held only in the xe tests' link order, not in the FULL_R3=1 node build whose link order inlines different helpers (state_full/run.sh linked store/mpt.tl late). | `9eb46413` | new: static budget depends on build mode / link order | proofs-to-speed | none (budget failures in the FULL_R3 build) | tl0c checks each @insns bound in every build mode that links the file (scorecard VMODES), or the bound is computed independent of inlining order | - |
| store/state_r3.tl forked r3's workers over a private node pool, account slab and keccak JIT arena, so each kept a copy-on-write image of them (memory doubled as the node wrote), and a catch-up wrote the tries while workers could still read them; now the pool is a MAP_SHARED memfd, the provider copies account records into its index before the fork, keccak blocks move to globals, and catch-up stops the workers first. | `86f6fc7d` | new: concurrency/shared memory (fork over private mappings) | trusted-base | none (run-time) | trusted-base regions: every mapping declares its fork policy (shared/dropped/private) and a fork needs all live regions classified; a write to the shared trie pool needs the WorkersStopped token | - |
| r3's workers (store/state_r3.tl) were forked over every private mapping of the node, so every page the node wrote afterwards (overlay pool, history ring, buffers) was held twice, and workers kept every node they revealed with no cap; sr3_fork_skip now drops private writable mappings >=16 MiB except the needed ones, and sr3_cap catches up and restarts past TL_FULL_R3_MAXMB. | `11d8c3e7` | capacity | trusted-base | none (run-time) | fork takes an explicit list of region tokens the child may keep (others unmapped); the workers' revealed-node store carries @capacity(N, catchup) (73/74/76-style) | - |
| src-tl/tests/{aara,gens,hillclimb_facts,sugar}.files still named gen.tl and the DST host deleted by 659e1809, so those builds failed. | `fa968fa0` | harness: build list drift | corpus+meters | refused: scripts/test.sh lint/files (core group) checks every path of every src-tl/tests/*.files list exists | a gate that refuses a .files list naming a missing file (run over every list when a file is deleted) | bugrev/list_deleted_file |
| gen0.tl began calling lin.tl, aara.tl and costw.tl (lin.tl needs prover.tl's LW) but the DST, fuzz_native, lang2 hand, tv0.sh and mutate.sh gen0 build lists were not updated (scripts/mutate.sh, test.sh, tv0.sh). | `082a080c` | harness: build list drift | corpus+meters | none | one shared gen0 file list (sourced by every script) instead of per-script copies | - |
| Same bug as 082a080c (an earlier landing of the same fix): gen0 build lists in scripts/test.sh, tv0.sh, src-tl/tests/dst.files, fuzz_native.files, tests/lang2/hand.files lacked prover.tl, lin.tl, aara.tl, costw.tl that gen0.tl now calls. | `80d5ed39` | harness: build list drift | corpus+meters | none | one shared gen0 file list instead of per-script copies | - |
| scripts/test.sh build() wrote each program in place, so under loaded parallel runs a golden case could exec a binary still being written (exit 126, different set each run). | `7243c85f` | harness: flaky (non-atomic artifact write) | corpus+meters | none | builds write to a temp name and rename atomically (script lint: no direct write to a program path that is executed) | - |
| tests/node/xe_m1/run.sh read its input list from ONLY, the variable scripts/test.sh uses to select tests, so under test.sh the test ran the test names as inputs instead of its own list. | `3814e95c` | harness: env var name collision | corpus+meters | refused: scripts/lint-tree.sh (core group, lint/tree) fails a script that takes ONLY or BIN from the environment outside the scripts whose interface they are (scripts/test.sh, the bugrev and oracle runners, the launcher's reference); scripts/node-rpc/queries.sh's own ONLY, the last one, is QUERIES_ONLY now | script lint: a test reads only variables namespaced to it (no shared generic names such as ONLY/BIN) | harness/generic_env |
| The 0af1e5b4 re-baseline was measured while 94343dea added xe_sys.tl's @trusted xo_dontneed, so main's scorecard --check read trusted_lines 7855 > 7852 and trusted_fns 893 > 892. | `8b5d2a83` | harness: ratchet baseline drift (measured off main) | corpus+meters | scorecard --check | a ratchet baseline commit must be measured at its own merge result (CI recomputes and refuses a mismatch) | - |
| scripts/scorecard.sh metered only the default validator and full-state follower (node.files), so files linked only by other modes (STATE_FILES=xe, disk3 and its xe seam, pipelined propose, witness follower) were invisible to trusted_lines, checked_lines, legacy_files etc. | `0af1e5b4` | new: harness: meter coverage gap | corpus+meters | scorecard --check now fails on a linked file no counted build covers (unless listed 'unlinked') | already the rule added by this fix (coverage check over every build script's sources) | - |
| xe/xe_nst_d3.tl xn_jn, xn_jmark and xn_jent could be called from a forked process, which holds only a stale copy of the record table owner's journal; they now halt (93) outside the owner. | `bc42c412` | resource lifecycle (workers, children, waits) | trusted-base | run-time halt 93 | journal accessors take the record table's owner token (sealed, minted only in the owning pid, as d3write's owner token) so a forked child cannot call them | - |
| scripts/engine/budget.py summed every @budget stage into one program-wide total, so 1ea31a7a's xe stages (2.30 us/tx) joined the pipelined propose's 9.00 and tests/node/pipe_budget's <= 10 us/tx check failed on main; --strict also asked PP logs for xe stages. | `ce6b9535` | new: harness: meter aggregation across pipelines | corpus+meters | tests/node/pipe_budget (per-pipeline totals) | @budget carries its pipeline as a typed field (pipeline=xe/pp) and budget.py refuses a total across pipelines | - |
| node/state_disk3_xe.tl used a remembered or stored commitment (a 2.68 GB map) for groups without ACC, d3e_owner checked only xe's owner and not the record table's, a gap in a block's slices silently lost entries from r3, and an undo with >4,096 destroys rebuilt only part of them; now no ACC means zero, both owners are checked, a gap stops (77) and the large undo stops. | `bd7bd9d7` | missing validation | trusted-base | run-time stops 77 (gap) and owner halts | slice stream offsets typed (start == previous end) so a non-contiguous slice is unrepresentable; seam entries take both owner tokens (V3Own and XeOwn) | - |
| With xe as owner of the expiring-nonce ring and seen slots (in its arenas, record-table entries xe-owned), node/state_disk3_hot.tl's d3h_sync copied their stale committed values into its tables, and a forked reader's seen answer (state_disk3_rds.tl) followed a probe that missed an xe-owned entry; d3h_open now leaves the tables off when d3_xe_on. | `91df73e1` | stale read (cached value reused after a change) | trusted-base | run-time tests/node/state_disk3/xe.sh (tables off) | ownership: entries owned by xe have an XeOwned type d3h cannot read or mirror; the d3h tables need a NoXe token from d3h_open | - |
| 1967b171 made tests/launcher/reference.sh read TL_VAL_BIN, but it is the shell reference that tests/launcher/differential.py compares with the TL launcher (src-tl/launcher/config.tl), whose contract names BIN, so node/launcher failed. | `1fc09f44` | new: harness: reference diverged from the implementation's contract | corpus+meters | tests/launcher differential (node/launcher) | the reference and implementation read their env names from one shared contract list the differential checks | - |
| After fork a process's stack pages are copy-on-write (and below the parent's deepest call unmapped), so a forked xe process's first deeper call (e.g. its first futex sleep) took a page fault inside a metered block after attach; xe_mem.tl xm_open/xm_attach/xm_attach_all now call xe_sys.tl xo_stack to write 64 KiB of stack. | `07580354` | new: first-touch fault after fork (stack not prefaulted) | trusted-base | run-time tests/xe_mem (0 faults in a 48 KiB-deeper call) | fork/worker lifetime typestate: a forked role's token is minted only by an attach that has prefaulted stack and regions (Attached requires StackTouched) | - |
| bench.sh's SRC hash took src-tl/xe/xe.files (1ea31a7a) but tests/node/xe_m1/run.sh's did not, so nb-xe was built into a different bin directory than xe_m1 looked in and every TL_XE=1 builder run failed to start. | `ac727174` | harness: config drift | corpus+meters | none | the bin-directory hash comes from one shared helper both scripts source | - |
| node/pipe.tl had pp_done's @insns between its @budget and fn, and scripts/engine/budget.py only reads a @budget directly above the fn, so pp_done's stage budget was skipped. | `4a2f2240` | new: harness: annotation silently ignored by position | corpus+meters | none | tl0c parses @budget as a function attribute (order-independent) and budget.py takes them from tl0c's output; or budget.py refuses a @budget not attached to a fn | - |
| In node mode nothing called xe_init, so TL_XE was never read and xe_block_begin ran with xe off, and the validator's TL_PAR default (vg_par_default, a quarter of the CPUs) turned xe off anyway; xe_nb.tl now calls xe_init on first use and sets imp_px_dflt = 0. | `1c567381` | new: use before set (init order) | lifecycle | none | lifecycle: xe_block_begin takes an XeInit token (or @after(xe_init)) so a path that never initialized xe does not compile | - |
| After c25c9197's whole-tree count, the xe sealer, r3 feed and account index budgets (9a1ab6b0, 2ee46dd2) had added @cost lines the baseline did not include, so cost_assumed read 21 against its recorded cap. | `df9c1fe8` | harness: ratchet baseline drift (measured off main) | corpus+meters | scorecard --check | ratchet baseline recomputed by CI at merge | - |
| scripts/scorecard.sh's cost_assumed read only the validator and follower build lists, so @cost lines in files of other modes (STATE_FILES=xe, the disk3 seam) were never counted. | `c25c9197` | new: harness: meter coverage gap | corpus+meters | scorecard cost_assumed over all src-tl | meter counts the whole tree (as meter.sh does for @trusted) | - |
| tests/xe_ring's pair case faulted now and then ('M 47 1 0'): fork left the consumer's stack copy-on-write/unmapped below the parent's deepest call, so its first futex sleep (xq_wait/xq_sleep/xo_wait) after the checked window took a page fault; xe_ring.tl xq_attach now writes 64 KiB of stack (xq_stack). | `504c7991` | new: first-touch fault after fork (stack not prefaulted) | trusted-base | run-time tests/xe_ring stack D | same as 07580354: attach typestate requires prefaulted stack before a role token is minted | - |
| 95ef145b set the hand_written_lines ratchet to 13924, measured before its rebase over commits adding 22 lines (node_build.tl, import.tl, propose.tl), so scorecard --check failed on main. | `3dd96ca4` | harness: ratchet baseline drift (measured off main) | corpus+meters | scorecard --check | ratchet baseline recomputed by CI at the merge result | - |
| scripts/node-follow/run.sh and p2p.sh, node-replay run.sh, bench-later.sh, bench-rust.sh, bench-par.sh and tests/launcher/reference.sh took their binary from bare BIN, so a host environment exporting BIN made them run another program. | `1967b171` | harness: env var name collision | corpus+meters | refused: scripts/lint-tree.sh (core group, lint/tree) fails a script that takes ONLY or BIN from the environment outside the scripts whose interface they are (scripts/test.sh, the bugrev and oracle runners, the launcher's reference); scripts/node-rpc/queries.sh's own ONLY, the last one, is QUERIES_ONLY now | script lint: no script reads a bare generic env name (BIN, ONLY); each reads a namespaced one | harness/generic_env |
| tests/node/tlnet's verify_net.sh, rpc.sh, p2p.sh, es_fault.sh, pipe_spec.sh and harness.sh read the validator from BIN, so a host exporting BIN started another program as all five validators and bugrev/d3_vpx_churn failed there at every commit. | `aa9a8fe0` | harness: env var name collision | corpus+meters | refused: scripts/lint-tree.sh (core group, lint/tree) fails a script that takes ONLY or BIN from the environment outside the scripts whose interface they are (scripts/test.sh, the bugrev and oracle runners, the launcher's reference); scripts/node-rpc/queries.sh's own ONLY, the last one, is QUERIES_ONLY now | script lint: no bare generic env names | harness/generic_env |
| xe/xe_nb.tl xe_init's prefault loop stored a byte every 4 KiB for 32768 pages from XE_SEEN, but the seen table plus expiries span (XE_MISC - XE_SEEN)/4096 = 22528 pages (xe_kern.tl), so it wrote into XE_MISC and past XE_BYTES (XE_SEEN + 128 MiB > 327,155,712). | `6bab3e56` | unchecked index / bounds | units | none | units/regions: mm carries @span(XE_BYTES) and the store8 is proven (65) in checked code, with the loop bound from the layout's offsets (an offset minus an offset is a length) | - |
| drivers/node_build.tl printed nb_usf exec_us_f / exec_tx_s_f after the fields tests anchor on (after cap= and kw 31), shifting what tests parsed by position. | `662fb8b5` | new: harness: output format drift (positional parsing) | corpus+meters | none | tests parse the driver's lines by key, never by position (or the line format is one declared schema checked by both) | - |
| src-tl/xe/xe_cold_mem.tl xc_put applied an ACC (commitment) record that follows an account group with ACH zero (account removed/absent), so store/state.tl's commitment write re-created the removed account as an empty leaf and the root was wrong; per docs/engine/state_iface.md s3 such an ACC carries only the old commitment for undo. | `cc292429` | out-of-order / wrong state | node-specs | refinement: @refines(xck_ref, xck_abs) on xc_put, xc_block and xc_undo, discharged by refck_xecold (refck_xecold: REJECT phase=apply what=abs.exists key=1), bugrev/xc_acc_after_removal; the disk3 seam's twins (d71f2a8e, bd7bd9d7) have no seam checker yet | write-set records as an enum with an undo-only ACC variant after a removing group (exhaustive match: xc_put has no apply arm for it), or a node-spec of state_iface s3 checked against xe_cold | bugrev/xc_acc_after_removal |
| scripts/storage/load.sh passed the dump's file size (incl. chunk headers and the 366 MiB nonce ring) as txgen --bloat-mib, so ~3.5% of recipients at 10 GiB lay past the dump's holders at zero balance and their 0->x TIP-1060 credit pushed memo transfers out of gas (~2.3% reverts both arms). | `1152d182` | harness: config drift | corpus+meters | none | script derives --bloat-mib from the dump's own holder metadata (holders.py) and refuses a run whose revert rate is above zero / whose recipient set is not a subset of the dump's holders | - |
| scripts/engine/xe_cg.sh's tlb file list lacked src-tl/xe/xe_ring.tl and xe/drivers/xe_ringbench.tl after the sysbench started using xe_ring.tl, so the script's build broke. | `c05a1e24` | harness: build list drift | corpus+meters | tl0c unknown-name error at the script's build (not gated) | build file lists derived from one manifest (like tests/*.files) and every script build compiled in the gate | - |
| src-tl/xe/xe_kern.tl checked the block/fork gas caps after the expired valid_before check, while hd_aa (handler.tl:2282,2286 vs 2303) checks the caps first, so the kernel's rejection reason differed from the reference (tests/xe_kprop case 6, 28 mismatches in 2,000 blocks). | `ec354f25` | reference parity (validation order) | node-specs | run-time test src-tl/tests/xe_kprop (property vs hd_aa) | one shared validation spec/ordering for hd_aa and the xe kernel (generated check sequence, or @after(gas_caps_ok) on the valid_before check's sealed result) | - |
| src-tl/xe/xe_kern.tl rejected gas limits before an expired valid_before and treated vb == 0 together with expiry, while hd_aa checks expired vb != 0 before the gas limits and vb == 0 only after the fee check; ordering mismatch with the reference (superseded/refined by ec354f25). | `4c319762` | reference parity (validation order) | node-specs | run-time test src-tl/tests/xe_kprop | shared generated validation order with hd_aa (spec), or sealed-check ordering via @after | - |
| scripts/storage/txgen.nu started the reference node without --faucet.node-address, so its faucet submitted mints to the default localhost:8545 while load.sh ran RPC on PORT: every tempo_fundAddress call failed. | `a3b1e341` | harness: config drift | corpus+meters | none | script asserts every port/endpoint flag is derived from the one PORT variable (no default endpoints) and fails fast when the fund step errors | - |
| src-tl/store/state.tl's table hashes (st_h4 etc.) were masked without folding the high half; the last mix spread changes only upward, so slots 0,1,2,... of one account shared a home cell and probe cluster; added st_hfold. | `0884fb60` | unbounded cost (hash clustering) | proofs-to-speed | none | a probe-length @budget/property on the state tables (max probe per lookup bounded in tests), or a typed hash-to-index helper that must go through a fold before & mask | - |
| scripts/harness/tempo exported TL_GOSSIP_DEEP=0 for every node, so a lone node with no peers still paid per-transaction gossip work (29.8k vs 32.6k cold tx/s on disk3 50k). | `0cca20d0` | harness: config drift | corpus+meters | none | harness sets topology-dependent knobs only under the topology flag (--trusted-peers) and prints/asserts the effective config per run | - |
| drivers/engine_decode.tl still called rpc_workers.tl's rfr_stage after the front workers moved to node/rpc_fw.tl, and scripts/node-witness/fetch-recent.sh built node_state without fetch_live/state_units.tl and rlp.tl: both builds broke. | `ea15e7a4` | harness: build list drift | corpus+meters | tl0c unknown-name errors at those builds (not gated) | every driver/script build compiled in the gate, build lists from one manifest (build_contract.py) shared by scripts | - |
| net/peers.tl's consensus member connections (dialed and accepted) left Nagle on, so small writes (votes, last block segment) waited for the peer's ~40 ms delayed ack; net/dpeers.tl dw_nodelay already set it (38% of empty blocks' verdicts 40-49 ms late on AWS run 46123986949). | `fa7a8adb` | duplicate unchecked path | lifecycle | none | one connection-setup helper returning a sealed Conn only after setsockopt(TCP_NODELAY), used by every peer path (sealed token) | - |
| node/vpx.tl vpx_hand/vpx_start forked TL_PAR persistent verify workers under disk3, which lacks the write-set mirror they follow (state_disk3_stub ovl_mirror_bad 1), so every block >=128 txs forked and reaped them twice on the validator thread (~150 ms + 3 us/tx between arrival and verdict); now gated on if_par_veto. | `3455bdfb` | unbounded cost | trusted-base | run-time test bugrev/d3_vpx_churn (tests/node/tlnet/verify_net.sh) | vpx workers require a capability token (ParOk) that only a store with a mirror can make; disk3's store makes none, so vpx_start without it is a compile error | bugrev/d3_vpx_churn |
| the bugrev runner skipped a case with a missing result file and counted one without PASS/FAIL as passing, so cases whose subshell never started, was killed or hit a full disk vanished and the run could exit 0. | `056e1c9c` | harness: missing verdict counts as pass | corpus+meters | none | test runners fail any selected case without an explicit verdict line (default-deny), and count verdicts against the selected list | - |
| Commit e28baa34 truncated docs/REAL_STATE.md (~2,360 lines lost); restored. | `f44592f5` | docs: truncated file | corpus+meters | refused: the long docs end with an end line (<!-- end: PATH -->), and scripts/lint-tree.sh (core group, lint/tree) fails a doc whose tail is lost (harness/doc_cut) | gate refuses a commit that deletes most of a tracked doc (line-count drop check) unless marked | harness/doc_cut |
| node/pipe_glue.tl vgl_vt_node_propose set the sticky vg_spec = 0 before the vd_n > 1 branch, so a pipelined validator among several never built speculative children after its first proposal. | `d2644704` | out-of-order / wrong state | lifecycle | 72 (ppg_nospec @pre(n <= 1)); bugrev/pipe_spec_multi | 72: @pre(n <= 1) on ppg_nospec (already the rule) | bugrev/pipe_spec_multi |
| scripts/netbench/aws.sh used $1 after shifting (wrong file names) and gh run watch, which dies when its token expires mid-run, losing the run's status and artifacts. | `e433ec7f` | harness: lost result | corpus+meters | none | bench drivers poll a run to completion and refuse to report a run without a recorded conclusion | - |
| store/v3_rt.tl's write entries (v3t_aput, v3t_sput, v3t_akill, v3t_revert, v3t_abort, v3t_drop, v3t_commit1, v3t_evict, v3t_aset_srne, v3t_store_ahead) took no V3Own, so only run-time pid/handle checks stopped a forked writer; and pr_fork still forked the speculative build child under disk3, which halted at its first state read. | `4dd82faf` | resource lifecycle | trusted-base | 118 (V3Own until fork); bugrev/v3_own_write | 118: every shared-word write takes V3Own (already the rule) | bugrev/v3_own_write |
| scripts/storage txgen pipeline needed nu >= 0.117 and uv, which setup.sh did not install; a box without them died silently, and run.sh lost the axis script's exit status through sed. | `355917f8` | harness: missing dependency check | corpus+meters | none | scripts check tool versions up front (sb_nu_ok) and keep pipeline exit status (pipefail) | - |
| In disk3 a read writes the shared record table (d3_acct/d3_slot fills via v3t_afill/v3t_sfill, d3_cadd, referenced bits), and forked children (speculative build child P 2, mempool's workers) read through bk_state_* and raced the owner's inserts, eviction and commits. | `c316a76c` | resource lifecycle | trusted-base | 118 (V3Own until fork); bugrev/v3_fork_fill, bugrev/v3_own_token | 118: inserts take V3Own made only by v3t_own (already the rule) | bugrev/v3_fork_fill, bugrev/v3_own_token |
| After a restart a lone validator proposes its own DKG dealer log again (vg_mylog_fin not set on replay), and node/pipe.tl pp_propose sent every proposal with extra data the old (non-pipelined) way, so no block after the restart was deferred. | `1d26b3b8` | unbounded cost | lifecycle | run-time tests bugrev/pipe_extra_idle, tests/node/pipe_devnet step 4 | the extra-data field typed as a vouched value (pp_xok sealed token) that the pipelined seal accepts, so the old-path fallback is not taken for our own log | bugrev/pipe_extra_idle |
| r3's publish check stopped TL_PAR workers only after their write landed in the parent's open slot of the shared record table (d3s_aput -> v3t_aput), and d3_owner's getpid check ran only at begin_block/ovl_open/commits; now every d3s_* write wrapper checks d3s_own first and the store open sets if_par_veto. | `989bd41c` | resource lifecycle | trusted-base | 93 run-time halt (d3s_own); later 118 via V3Own (4dd82faf, bugrev/v3_own_write) | 118: writes take V3Own (landed in 4dd82faf) | bugrev/v3_own_write |
| Forked children (TL_PAR per-block workers) inherited r3's producer state and published into r3's rings (r3_acct, d3s_acct_e), writing heads behind the producer so a tail passed the published head (R3_E_SEQ, exit 74). | `4af4654e` | resource lifecycle | trusted-base | 118 (R3Prod until fork); bugrev/r3_fork_token, bugrev/r3_fork_publish, units/reject_r3prod_fork | 118: every publish takes R3Prod (already the rule) | bugrev/r3_fork_token, bugrev/r3_fork_publish |
| store/v2_root.tl v2f_init and v2f_merge_start (from 37645e2e) mapped tables on first use from functions the disk3 block path reaches, so tl0c refused the STATE_FILES=disk3 validator build with error 61 (run-phase allocation) at de7b9ed. | `9c9d142e` | resource lifecycle (run-phase allocation) | perf: static allocation | tl0c error 61 (caught at compile time; main broke because the disk3 validator build was not gated) | 61 already rejects it; the missing rule is a gate that builds every STATE_FILES validator variant before merge | - |
| The validator ran at the default soft RLIMIT_NOFILE 1,024 so front workers hit EMFILE (one spinning) and new connections waited in the listen queue; node/rpc_fw.tl also blocked non-send requests behind ring admission and vr_poll_until drained rings before hand-overs, starving eth_blockNumber under 150k tx/s. | `fe1eef88` | capacity | node-specs | none (box run measuring probe answers) | fd capacity as a declared @capacity raised at startup (fw_nofile) and checked against max connections; admission typed per-method so only send calls can wait on the ring | - |
| scripts/mixnet/{soak,check,fault}.sh declared local arrays without a value then filled them; under set -u a bash that leaves them unset failed with 'free: unbound variable'. | `992da94b` | harness: shell portability | corpus+meters | none | shellcheck/lint in the gate requiring initialized locals (local -a x=()) under set -u | - |
| The voter journals its notarize vote once node_propose returns while JOURNAL.blocks keeps only finalized blocks, so a lone pipelined validator killed between notarization and finalization restarted without the block it voted for and every later proposal failed PR_NOPARENT forever. | `e0a778d0` | out-of-order / wrong state | lifecycle | 132 (ppc_voted @after(ppc_keep)); bugrev/cand_unkept_pipe, tests/node/pipe_devnet step 4 | 132: @after(ppc_keep) on the vote path (already the rule) | bugrev/cand_unkept_pipe |
| Under store/v2_merge.tl v2_finalize_given no trie was ever made or deepened (v2_commit_tries not run), so a growing owner was rooted whole at every merge (one serial v2_build job past 65,536 leaves): 370 vs 203 ms finalization at 1.31M leaves. | `2896e64c` | unbounded cost | node-specs | run-time tests tests/store/v2_dst.sh and v2_kill.sh (canaries 45, 46, 47) | an invariant/property that every live trie sits at its count's depth after any finalization (typed merge result that must carry committed tries) | - |
| node/state_disk3_pfb.tl's prefetch slot fill read expiring-nonce ring and seen slots from v2 instead of answering from the resident v2q tables (d3h_answer) first as d3_slot's miss path does since ba1f24f4, so the two fill paths could differ (latent) and it read pages it need not. | `fdbe527e` | duplicate unchecked path | node-specs | none | one fill function shared by d3_slot's miss and the prefetch (or a sealed SlotFill token only d3h_answer-then-v2 can make) | - |
| d3_close on the block path restarts r3 every TL_D3_R3_EPOCH finalizations and r3_start reached keccak_use_jit (jit_map's mmap) in each worker's setup, so tl0c refused the disk3 validator build with error 61 at 31719a0. | `3c602d5e` | resource lifecycle (run-phase allocation) | perf: static allocation | tl0c error 61 (caught at compile time; main broke because the disk3 validator build was not gated) | 61 already rejects it; gate builds every STATE_FILES validator variant | - |
| mp_root_put (45b7866f) in node/mempool.tl called trie_put and IF_UNAVAILABLE, which tests/node/mempool's standalone build lacks, so tl0c rejected it (error 30, unknown name); moved to voter.tl vt_root_put. | `02040982` | harness: build not gated | corpus+meters | tl0c error 30 (caught at compile time; the standalone build was not gated before merge) | gate builds every test's standalone file list (tests/node/mempool) before merge / module dependency rules | - |
| tests/store/v3_pf.sh derived the rotating seed from HEAD's hash digits and sh arithmetic read a leading 0 as octal (e.g. 0953), stopping the store group. | `95365df9` | harness: input parsing | corpus+meters | none | scripts strip leading zeros / use 10# base for derived numbers; shellcheck-style lint for arithmetic on external digits | - |
| store/v2_wal.tl recovery took a record whose two mirrored copies both failed their checksum for the torn end of the log, silently dropping an acknowledged block (X 14883 reopened at 50 after 51 was acked); now v2w_read_mend rebuilds it and v2w_followed reports damage. | `25deba2e` | missing validation | node-specs | run-time tests bugrev/wal_mend_x14883, bugrev/wal_damage_x15066 (tests/store/v2_dst.sh) | a typed recovery result distinguishing TornTail from Damaged (enum, exhaustive match) where TornTail requires proof no later record header follows | bugrev/wal_mend_x14883, bugrev/wal_damage_x15066 |

## Verification track

Properties no type or local check decides, proven by a prover or verifier
the way @total is, each a default-on annotation with a meter and a ratchet.
Each row states the property, the prover and fragment, whether the proof is
unbounded or bounded (or only tested), its soundness caveats, the corpus bugs
the verifier rejects, and the proof's build time and run-time cost.

| rank | property (default-on) | prover, fragment | unbounded / bounded / tested | caveats | bugs caught | proof time, run-time cost | meter | commit |
|---|---|---|---|---|---|---|---|---|
| - | functional equivalence: xe/disk3 transition == interpreter (executable spec) == the reference precompiles; tl0c's x86 == interpreter (translation validation) | in progress | | | | | | |
| 1 | refinement: xe (intake, kernel, shards, cold tier, r3 feed), disk3, r3 streaming roots and deferred roots refine the reference state machine per block step: `@refines(REF, ABS)` or `@unrefined("reason")` required on every engine step function in scope (docs/ARCHITECTURE.md, Refinement) | bounded model checkers in tl (src-tl/tests/refck_*.tl), engine and reference in one program, ABS over the engine's whole state (every universe key read back through the engine's own read path, plus the root, plus what it defers forced) compared after every step, over every step sequence within a stated universe and depth; reference = refck_spec.tl (store/state.tl's semantics as maps) rooted from scratch by refck_root.tl (no code shared with store/mpt*), xe_ref.tl for the kernel, the node's own decode/intrinsic gas/admission for the intake; per-checker bounds in docs/ARCHITECTURE.md | bounded for the engine steps (exhaustive within each stated universe and depth, plus wrap families to 600 closes); unbounded for r3's hot-leaf protocol (refck_r3hot: 1-step induction over every concrete per-key state through the real r3_written, r3_hot and r3_hot_mark_all, every close number; coverage only, root equality stays bounded); random lines are tested only | keccak assumed collision-free where roots are compared (every checker also compares the fields themselves); the references are hand transcriptions (rs_ of store/state.tl, xe_ref of hd_aa, the cold tier's map of state_iface.md) or the node's own functions (refck_xein), so a bug shared with the reference is invisible; small universes (2-6 accounts); one process for the intake (no seqlock races); not driven: x4 segments, r3 at R=16 and bucket records, disk3 forked readers and build child | r3_hot_close_wrap, pipe_r3_heat_wrap and r3hot_close_wrap (1812e072; the unbounded proof fails at the induction step, witness close 257), xe_gas_table_early (8208c413), xc_acc_after_removal (cc292429), xe_seam_reject_undo_refck (d71f2a8e), xe_seam_noacc_cc_refck (bd7bd9d7, in part), xe_kern_vb_order (4c319762), xe_kern_gascap_order (ec354f25), xe_x3_rpc_sender (79be48d5), xe_x3_journal_epoch, refck_d3_has_storage_top (d3core review find) | no build time; the checkers run in GROUP=drivers/xe (.run about 3.5 min in all on 4 shared cores, .heavy about 40 min); run time zero: validator (full, disk3, xe, pipelined disk3) and follower ELFs byte-identical with and without the annotations | refines 56 of 56 engine step functions (100%, ratchet 56; x3's four steps joined the scope), 0 @unrefined; 75 @refines in all (state_full, state.tl, r3's protocol functions); refines_unbounded 3 (ratchet 3) | cd9b14e0, e4488d67, 321c28ad, 64f0d1b2, 9c9079da, 43d9059f (with the checkers' test commits) |
| - | translation validation: tl0c's x86 for every function of the validators (full, disk3, xe) has its tl0 source's outcome and ordered effects on every path, traps included (docs/ARCHITECTURE.md, Verification, tvx) | tvx (src-tl/tvx): both sides executed symbolically over hash-consed 64-bit terms, predicates decided once per path, every undecided one forked; fragment v1: loop-free functions with calls (opaque or inlined), global scalars and arrays, raw loads and stores, bufaddr, exit; syscalls, read/write/mprotect/argc/argv, arena_alloc and mmap, call2 and prefetch as ordered effects; division and remainder by a constant (magic multiply and divisibility test lemmas) | unbounded in the inputs for each validated function (every path of a loop-free function, within the path and term caps): disk3 5612/9647 (3245 strict), full 4740/8355 (2734), xe 5215/9018 (2964), 0 failed | checker facts assumed where the code has no check, counted apart (tvx_strict); effects before a trap not compared; call depth a resource trap, accepted only at the guard's own compare; opaque callees may write any memory; path and term caps (a function past one is skipped); skipped functions are not validated | 179f9a92 and 00520437 put back into tl0c/gen.tl: bugrev/tvx_pre_entry (tvx: get FAIL outcome x86=1 src=2 on path 0) and bugrev/tvx_span_entry (tvx: big FAIL outcome x86=1 src=2 on path 0), and the same 4/4 gen mutants in scripts/tvx.sh; 49/49 jcc mutants of the disk3 validator's code refuted (1 more equivalent: no path reaches it); 11/11 planted edits of the intrinsics' lowering (tests/tvx/intr_mut.sh) | tvx builds in 2.2 s (tlc 2.9 s); runs full 41.5 s, disk3 42.9 s, xe 43.2 s (scripts/tvx.sh, 4-CPU Hand); zero run-time cost (checks the shipped code, changes nothing in it) | tvx 5612, tvx_strict 3245, tvx_share 581 (ratchets 5600, 3240, 580) | |
| - | equivalence of fast paths with their references: hd_spend == xe_spend for every gas and price in u64; hd_ftt_sg == np_sstore and hd_ftt_sg == xe_sst_gas over every value class of SSTORE's gas and refund (docs/ARCHITECTURE.md, Verification, tvx, eqx) | eqx (src-tl/tvx/eq.tl on tvx's source executor): both functions on one shared path with shared unknowns, helpers inlined, the effect log replayed on word memory, results compared as hash-consed terms; paths refuted only by folding or by three stated lemmas (division bound, product limbs, quotient bound; 337 boundary cases spot-checked each run) | unbounded (all of u64 x u64; every path: 93, 12 and 64) | w_mul, w_add and w_div taken at their u256 contracts; disjoint memory for d, price, scratch and globals; checker facts assumed (768, 90, 448); source semantics only (the x86 is tvx's part); paths where hd_tw exits unset excluded | 18/18 planted edits refuted (tests/eqx/run.sh: 9 on hd_spend/xe_spend, 6 on np_sstore, 3 on xe_sst_gas) | 8 s for the proofs, 177 s for the harness; zero run-time cost | | |
| - | translation validation, the rest: loops (by induction at the loop head), vector and carry intrinsics; then the rest of functional equivalence (tl0c's x86 == interpreter for every function) | in progress | | | | | | |
| 6 | global invariants on the node path: supply conservation (TIP-20 sum(balances) == total_supply <= supply_cap, the fee manager LP sum, DEX credits), nonce monotonicity (2D and expiring nonces; the protocol nonce setters), gas (a tx fits only within the block gas left, a charge only lowers the gas left and a refused one changes nothing, a system tx adds 0 to the block sum, the per-block lane reset), the fork lookup writes only its cache, the exec journal's frame; docs/PROPERTIES.md "State-transition properties on the node path" has one row each | ledger: check.tl symbolic execution per op, alias case and path, prover.tl Fourier-Motzkin over the integers (sum deltas, step invariants, ensures, modifies, completes); carried to the node by gen0 and tv0 (translation validation of every pc_lg_* op against interp.tl over u256 terms). tl0: ensures.tl over the safety.tl interval and relation walk, modular per function (callers assume the clause), over scalar globals, parameters, result, old(), u64at span words and g[x] cell facts | ledger invariants and ensures: unbounded (inductive per op over every key and step); tv0: exhaustive per op within its path budget (250/250 ops, 39,084 paths; past the budget it fails); tl0 clauses: unbounded per function. Only tested: the protocol nonce +1 per included tx (hd_aa and tz_apply escape), block gas_used == sum (ImpErr.GasSum at import, none in build mode), receipt, tx and state roots commit to exactly the executed txs (root equality at import, Rust replay, bounded refck_*), fork monotonicity across blocks (tests/node/fork_schedule), journal entries restored by a revert | conservation holds of the generated modules; the hand-written glue in node/pc_tip20.tl, pc_fee.tl and the DEX and channel rest paths (np_dex_rest, np_chan_rest) is outside it, and the fees.tl and stablecoin_dex.tl model sums are model-only for the node; tv0 compares outcome and written cells, not reads or gas, and assumes bool cells hold 0/1; tl0 frames cover globals, not arena words (balances are heap words); 139 does not see a cell write through a pointer accessor (acct_balance, sv_bp, xe_cell) or an np_sstore outside np_lg_bst and np_lg_tsst; a clause that names a cell vacuously counts as proven (review catches it, not the checker); tv0 runs in GROUP=tv only, not in CI | no corpus bug newly (the class rows are rejected already, see the ledger row); 15 node-spec mutants; 44/44 module mutants (tv0); of the 41 state-write source mutants of the model specs, 40 rejected (z-no-config-write is run-time only: a map key read at its old() value is not in the grammar); 14 planted bugrevs | tlc check: tip20_core 0.12 s, tip20_node 0.45 s, fee_manager_node 1.91 s, stablecoin_dex_node 0.59 s, nonce 0.98 s, validator_config_v2_node 3.1 s (user CPU, loaded host); tv0 302 s for 27 programs; tl0 clauses within check0 noise; run time 0 (ELFs byte-identical) | specs_proven >= 2, specs_escaped <= 35; the oracle/static ratchet (tests/oracle/static.txt) | e5321761 (#845), 1bfca7a4 (#855), 44364cf0 (#875), 3fcd8fe2 (#856), 41ccd476 (#874), 0fc6be18 (#908), 8b947b4f (#919) |
| - | concurrency: data-race freedom (payload accesses ordered by happens-before), no lost wake or deadlock (futex timeouts off unless the protocol leans on them by design), one writer per shared word, recovery from a dead participant, and schedule independence (every complete schedule ends with the same result; xe_par's block also equals the serial kernel's) for 13 shared-memory protocols' real code: xe_ring, xe_pool, xe_par, xe_topo, xe_stage, xe_seal, r3, v3_rt, the stager and r3's restart, disk3's verifier workers, the fv reader and block-store writer, TL_PAR/TL_PARX and the warm-build mailbox; rule on by default: every futex function under src-tl is model-checked (tests/conc/covered.txt, checked against what the cases reach) or escaped with a reason (tests/conc/unmodeled.txt) | mc (src-tl/tests/mc.tl): an explicit-schedule model checker over the real code, instrumented by tests/conc/inst.pl (every shared load a scheduling point, every store buffered: x86-TSO; fences and futex calls drain), vector-clock races, preemption-bounded DFS sharded by first deviation; 17 harnesses, 201 cases (tests/conc/cases) | bounded: every schedule with at most PB preemptions (PB 1-3) over small workloads (2-4 participants, 1-4 items or blocks); not unbounded; disk2's two retired protocols are models from git history | x86-TSO (non-temporal stores' weaker order not modelled); the harness says which words are shared, payload or handed over; where a side is a model (a worker's run of a transaction, the v2 store) the model; protocols that lean on futex timeouts (XQ_O_NOFENCE, TL_PAR's nap, the stager, r3 today) are checked with the backstop on | corpus: r3fork (bugrev/r3_fork_mc), d3rd, d3fill, d3write (bugrev/mc_v3_*), r3bound (bugrev/d3x_r3_merge_inflight_mc), #654 twice (bugrev/mc_parx_*), px_wait_given_up (bugrev/mc_px_given_up), warm builds' stale generation (bugrev/mc_wm_stale_done), disk2's sealer_shared_regions and attach_inplace (bugrev/*_mc), the barrier counters' TODO closed; 6 planted guards as bugrev, about 60 planted cases; 14 live findings (lost wakes, a slot reuse, a check-then-act post); not explored yet: the stager's streamed restart (TL_D3X_SETTLE=stream, d3x_r3_layers), its shared index publish (d3x_sx_pub), the merge read-ahead warmer and d3x_gen_note's seqlock (the harness stubs them) | no build time (GROUP=conc: 201 cases, about 11 min on the 5-core Hand); run time zero: no shipped source changes (follower and validator ELFs byte-identical) | no build time; GROUP=conc: 201 cases, about 8 min on a 24-core box beside GROUP=core, about 11 min on the 5-core Hand; the light gate runs them in four shards (CONC_SHARD); run time zero: no shipped source changes (follower and validator ELFs byte-identical) | concurrency: 48 of 67 futex functions model-checked (ratchet 48), 19 escaped with reasons | #795 
| 4 | consensus voter safety and liveness (sx_mc): over every schedule within the bound, every finalized digest across honest nodes lies on one chain (one block per view and height); every vote the real voter (consensus/simplex.tl) emits is an enabled action of proto/simplex.tl's node and every view it enters is reachable (refinement per step); our vote is journaled before it is broadcast and a restore never re-enters a view the journal does not give; finalize only after node_certify ok, notarize only after node_verify ok; an equivocation drop drops a real second vote, and a signer's second vote of another block in a view is dropped while its first stays counted (checked on the voter's tally: the model counts every block a vote names); every jump past views is the model's K_JUMP; bounded liveness: from every state a GST continuation finalizes above every earlier finalization within K rounds. Default-on rule: every voter global is classified in the checker's snapshot and every `@run` handler is driven (lint in the default run) | explicit-state model checker in tl (src-tl/drivers/sx_mc.tl) running the real sx_on_* handlers of 4 voter instances; full concurrent state snapshotted and restored, 64-bit fingerprints in a shared visited table, one worker per CPU; spec = proto/simplex.tl via drivers/sx_ref.tl | bounded: n=4 with a byzantine node 3; default (tests/sx_mc.run): views <= 1 with the base, one drop, one crash, hooks pending, two byzantine votes, and views <= 2 with a certificate: 7,941,398 states, 14 of 14 transitions refined; heavy (.heavy): views <= 2 with a certificate and views <= 1 with two byzantine votes (GST from every state), views <= 1 with hooks pending and a certificate, a crash, a drop, and views <= 2 with a drop: 11,220,777 states, 14 of 14; largest single bound searched exhaustively: v=2 with a certificate (6,087,249 states); liveness bounded (one deterministic post-GST schedule per state, K = 2 needed, 3 allowed); nothing unbounded | round-robin leaders, one epoch, no certificate bytes; network as a set (received votes pruned, a crash re-sends every vote received); byzantine votes carry true parent views; 64-bit hash compaction (about 2e-6 chance of a skipped state at 8M); the snapshot is a projection argued complete in sx_known and spot-checked by replaying every 64th state; four honest voters did not finish at V = 1 in 6.5 min, so crashes are checked with three honest voters beside the byzantine one; v=2 with a crash and a certificate did not finish in 11 min on 12 workers (it first stopped at ~17.4M states on a checker gap, a restart forgetting the nullified runs of the voter's journaled older anchors, now kept), so no suite has that row; v=2 with one byzantine vote and a certificate did not finish in 330 s on 12 workers; trusts proto/simplex.tl as the spec | all 5 SXM_* voter mutants (codes 12, 84, 1, 80, 1); bugrev/sxmc_fin_after_null (12: a finalize vote the model does not journal), sxmc_notar_twice (1: a vote the model forbids), sxmc_fin_uncertified (81: a finalize vote before node_certify answered ok), sxmc_restore_view (60: restore re-entered a view the journal does not give), sxmc_null_unjournaled (80: a vote broadcast before it is in the journal), sxmc_any_proposer (1), sxmc_jump_any_vote (102: a view the model cannot reach), sxmc_equiv_repeat (85: an equivocation drop of a vote with no conflicting vote of its signer), sxmc_equiv_kept (91: a second vote of a signer in one view kept or counted) | no build time (a test driver); default run 74 s on 12 workers (861 s CPU), heavy 175 s on 12 workers (2,053 s CPU); run time zero: no node file changed | sxmc_transitions 14 of 14 (ratchet 14) | 59dc8492, 663f4689, 81d422e1, 56388ac9 |
| 3 | node-level consensus properties over the real node code (node_mc): P1 node_certify answers 1 only for a valid block this incarnation verified, decides for a held block, never pending (#119); P2 the catch-up run commits only on a passing finalization and refuses only failing ones (#192); P3 at every crash point every block the vote journal voted for is held and verified after a restart (the W3 restart); P4 an F line that says n=h names the voter's committed tip h, and every height it committed is in the block store and made durable (bs_durable) before the line's first byte (#159: the F line only after the durable commit) | model checker in tl (src-tl/drivers/node_mc.tl) linking node/voter.tl over the real import and full state, node/pipe_cand.tl and pipe_glue.tl under an in-memory file seam (page cache and synced bytes apart, EIO injection, directory loss), and node/val_fin.tl (node_finalized, vg_fline, vg_commit, vg_fin_state, split from val_glue.tl and concatenated to it in the validator build) over a block-store seam whose bs_put and bs_durable record the node's output position, its stdout read back from a pipe; each case in a process forked from the pristine node; P2 in cons_fuzz part D over the real rv_sy_* code | bounded: P1 every sequence of <= 5 hook calls (2,307; .heavy 7: 58,851); P2 all 2,048 gap x failing-answer cases on a 6-block chain; P3 54 crash points x every power-loss cut (855 states) for one 3-proposal scenario; P4 all 192 cases: every subset of b1, b2 (on b1), x1 (invalid) held, verified or not, then one or two node_finalized calls of b1, b2 or x1 | P1 enumerates hook calls, not simplex schedules, and argues restarts (voter.tl keeps nothing durable); P2 runs cons_fuzz's copy of vd_sync; P3 stubs node/pipe.tl, assumes finalized blocks and the vote journal durable, cuts bodies at 3 offsets; P4 takes bs_durable returning as durable (net/bstore.tl's forked writer and fdatasync are outside it), stubs the simplex state (no ' *', no leader count), vgc_cert and the stats, passes no certificate, covers 2 heights; JOURNAL.blocks durability against a crash is otherwise a compile-time order (tl0c/after.tl, error 132 over every path of the validator builds): vg_commit's state commit (vg_fin_state) and JOURNAL.cand's emptying (ppc_drop) are `@after(bs_durable)`, trusting fdatasync and that every commit of a finalized block goes through vg_commit | bugrev/mc_certify_pending_119 (P1: certify of a held block did not decide), mc_certify_unverified_119 (P1: certified a block this node never verified), mc_sync_base_192 (P2: refused height 1 that held no failing finalization), mc_cand_unkept_w3 and mc_cand_nosync_w3 (P3: the journal voted for p1, the restarted node does not hold it verified), mc_fline_commit_159 (P4: "nodemc: P4 violated: case 1 (held 1, finalized 1): the F line printed before height 1 reached the block store (the commit ran inside the line)"), mc_commit_unsynced (P4: "nodemc: P4 violated: case 1 (held 1, finalized 1): the F line printed before height 1 was durable (bs_durable)"), each 64 of 192 cases; the faithful edits are 132 before node_mc runs: bugrev/fline_commit_159, and for the block store order bugrev/bs_commit_unsynced and cand_drop_unsynced (132 at the commit and at the emptying); found on main: a failed open, write or fdatasync of JOURNAL.cand still hands the proposal to the voter (21 of 21 I/O-fault runs), and JOURNAL.cand's directory is never fsynced (24 of 54 power-loss states lose a voted block), both since fixed | no build time; default run (tests/node_mc/run.sh) about 9 s on 12 cores, P4 0.2 s of it (A/B in the PR); run time zero: every validator function keeps its size (functions moved, none changed) | nodemc_properties 4 of 4 (ratchet 4) | c9d27d4f, cd2a08fb, 59c55429, 2c381934, cd99fd0c, 64143871, feb88daf, (this PR) |
| 5 | crash consistency of datadir v2, disk3's given-root path and disk3's kept-layer commit path (crashmc; kept: v2_keep_root, v2_finalize_kept with a kept layer above, v2_unfin_pop after a finalization, the fall back to v2_finalize from staging, a drop with a kept layer held): at every disk op (write, fsync, superblock flip, WAL append, merge, close, WAL replay, create) a power loss recovers, in a fresh process, to the state after some block B with last acknowledged <= B <= last issued (root, meta, accounts, slots, codes equal the model of B; never a kept, unfinalized block's state), a second power loss during recovery recovers too, and every superblock flip carries durable gen + 1 in the other slot with no page it names written before it | crash-point enumerator in tl (store/drivers/v2_dst.tl mode E, tests/store/crashmc.sh) over store/simdisk.tl's deterministic outcome selector: each pending write lost, whole or torn after every sector, in issue order; lanes = online CPUs | bounded: every op of one workload (6 blocks, the plain, given-root and kept paths, KINDS 11: 184 crash points, 46 of them the kept path's) with outcomes exhaustive up to 3 pending writes and 64 combinations (114 points), 10 fixed outcomes past that (70 points), 2,157 outcomes, 3,381 recoveries, recovery crashed again at its first 3 ops; .heavy 16 blocks, P <= 4: 308 points, 13,724 outcomes, and the kept path at 15 blocks, P <= 4, LEVEL 4: 124 points, 7,521 outcomes (bucket 2) and 119 points, 7,114 outcomes (default bucket); nothing unbounded | 512-byte sector atomicity, fsync makes every earlier write durable, no bit rot or misdirected writes here (v2_dst mode X's job); simdisk stands in for v2_file/v2_wal_file/uring (simulated syncer, in-line merges, no reader pins, no file create, rename, directory fsync or write errors); one workload of small blocks; the kept path is the plain one only (no v2_keep_given, no r3 bucket records, no waiting layer or v2_keep_xk), carries no meta or codes, and merges only with no kept layer above (simdisk's in-line merges); disk3's stager with a forked merge in flight cannot run over simdisk | bugrev/crash_meta_reopen (b1dd9c68: reopen failed at point k=6), crash_merge_nosync (reads differ), crash_ack_nosync and crash_syncer_nosync (recovered a block outside the range), crash_lw_stale (reopen failed); on the kept path crash_kept_wal_layer (planted: the kept finalization's WAL record from the top kept layer: "crashmc FAIL point k=28 op=fsync kind=kept phase=finalize blocks 3..4 pending=2 outcome=W,L: open failed") and crash_kept_ack_nosync ("crashmc FAIL point k=16 op=write off=16384 len=4096 kind=kept phase=finalize blocks 2..3 pending=5 outcome=L,L,L,L,L: recovered a block outside the range (got 0)"; the first point printed depends on the lanes); found on main: the WAL ring's wrap guard lets a record overwrite the acknowledged, unmerged one before it (point k=147, open failed (got 4)); not caught: v2w_canary 7 (a kept finalization keeping the segments above it: RAM summaries only, never the disk; v2_dst mode U), v2_retired_reopen, wal_mend_x14883, wal_damage_x15066, d3x_r3_merge_inflight (outside the enumerated model) | no build time; default run 4.9 s wall on 12 lanes of the 48-core bench box (3.9 s for KINDS 3 there), heavy kept lines 31 s and 24 s wall on 12 lanes; run time zero: validator, follower and disk3 validator ELFs byte-identical (simdisk and v2_dst are in no node build) | crashmc_points 184 of 184 (ratchet 184) | 34f89fee, 8f4d9d4d, e58e3b2f, aa597dc6, e0265fd8, afc5ab0e |
| 2 | resources beyond @total. (a) memory high-water bound per process: `tlc mem0` prints every program's bound (no annotation needed) as a linear form in its `@mem_input` globals: RW data + code + 8 MiB stack + arena + every anonymous or shared mapping times how often it can run; a mapping's or a global array's resident bytes held to its `@mem_fill` fill counter; a process-tree bound (`mem tree`: the parent plus each forked child's own sites and its private copy of what it writes); `@mem_budget(N)` on main bounds the process, on any other function the bytes one call allocates; 212 over budget, 213 no bound, 214 a resident fill not sized by an input, 215 an arena buffer regrown without doubling (escapes `@mem_grow`/`@mem_once` with reasons, counted). (b) constant time by default: every function a declared secret (`// ct-secret`: signing keys and their text, nonces, ECDH/X25519 scalars, AEAD/HMAC/HKDF keys, the transport's keys, the BLS threshold share and the DKG's shares and polynomial) can reach, whatever its name, has no branch, loop bound, index, address, division, call2 or syscall argument on a secret, and passes no secret to a variable-time public function, at source and in its emitted x86 (every conditional jump's target named by a cost event); the secret-handling set is derived. No allocation in the run phase moved to "perf: static allocation on the block path" (below) | (a) src-tl/tl0c/mem.tl in check0/mem0: call-graph post-order, per-function linear forms (constant, 16 inputs, 8 parameters), site sizes from a linear evaluator else safety's interval upper bound (cost.tl ic_ahi), multiplicity from cost.tl trip counts or fuel, once regions (@once, inferred first-use and never-zero functions, local-flag blocks, transient mappings), cycles bounded per memory kind, if/else and fallback paths as a max; (b) src-tl/crypto/cttaint.tl inside ctx86: whole-program interprocedural taint (may-secret and may-point-to-secret sets), parameter-polymorphic summaries, field-sensitive stores, scratch globals and @slots regions followed per call tree with proven kills and entry state as a pseudo-parameter, least fixed points; x86 jump targets matched against cost.tl's events | (a) proven for all executions; finite for 132 of 135 test programs and all 5 node builds, but loose (validator 6.3e14 B + 312 B/account + 168 B/slot + 48 B/code + code bytes + 0.047 x RPC ring: a 6e14 B constant from st_compact_par's buffer counted at fuel 2^40 blocks a @mem_budget); the process tree is finite for 108 of 135 test programs and no node build (fork counts not bounded, reaping not followed); (b) proven for all inputs on 24 programs: the full validator, validator_xe, follower, consensus validator, transport, devp2p and crypto drivers, 0 violations, 0 unattributed x86 jumps; the node's ed25519 key and the share file's text are not declared yet (about 2,000 sites through network and journal code) | (a) trusted: @trusted syscall6 with a non-const number, call2 targets, kernel memory, page cache, the default stack, MAP_FIXED remaps (st_shm_over), that every index used with a @mem_fill mapping came from its counter; per process and process tree, not per cgroup; (b) assumes mul/adc/shift and vector compares take data-independent time and trap branches never fire; pointers stored to memory and loaded back are not followed; cache timing of public addresses not modeled; a JIT computes what its tl0 path computes; @slots indexes stay in their slot; escapes trusted and counted: 261 declassify, trusted and reset over the 24 programs (validator 27 declassify, 22 trusted), plus public roots and fields | (a) bugrev d3_evict_grow (disk2's record-budget growth put back as a new slab mapping in disk3's idle pass: violation 212 on `v3t_sslab = v3t_shm(V3T_SSLAB);`), d3_fill_unheld (disk3's slot table held only by its slab's size: 214 on `if v3t_sn >= V3T_SMAX {`), vt_keep_linear (5143bacc's n + 64 regrowth: 215 on `vt_raw[s] = nd_alloc(n + 64);`); config checks: bloat10gf start-up OOM (70.1 GB > 25.8 GB, the slot slab) rejected; X2's 75 GiB 150k warm config: the parent alone 20.3 GB of 25.8 GB at the measured r3 pool (slot fill 8.05 GB, RPC ring 6.74 GB), each forked child at least 4.08 GB, so the tree is over and unbounded (14 causes): consistent with the OOM, not a proof of it; the literal disk2 bug is not caught (disk3's table halts full instead); 215 found four live regrowth leaks (escaped, handed off); rh_listen's per-line remap fixed (21c9d7c0); (b) 17 bugrev cases, each "cttaint: FN FILE:LINE: RULE": ct_ecies_vartime_mul (11beed37), ct_ecdh_ladder_branch, ct_cp_tag_eq, ct_ns_eq, ct_ecies_tag_early, ct_rlpx_mac_early, ct_x2_ladder_branch, ct_sg_mulg_index, ct_sg_mulg_skip, ct_sg_nonce_branch, ct_ed_take_r_bound, ct_na_nib, ct_dw_unhex, ct_dw_tohex_index, ct_dk_scalar_ok, ct_dk_share_eq, ct_sm_lookup_index; shipped timing fixes: dk_scalar_ok on a dealer's private share (#790), hex key decode and encode (#791), dk_reack's resent-share compare (#826), and a declassify that hid sign_hash's key path into the nonce (8cf0b431) | (a) build0 unchanged; check0 within noise, mem0 +0.1 s on the validator; meter.sh +~30 s; (b) not in tl0c: 0 s build; ctx86 +~2 s on the validator, ctlint run.sh ~45 s for 24 programs; run time zero for both: validator, validator_xe, disk3 validator, follower and the crypto ELFs byte-identical; #790, #791, #826 and 21c9d7c0 change startup, per-input-line and per-dealing code only | mem_bounded 132 of 135, mem_node_bounded 5 of 5, mem_node_causes 0, mem_escapes 6, mem_resident 11, mem_tree_bounded 108, mem_tree_causes 59; constant time 1,956 secret-handling functions in 24 programs proven at source and x86 (ratchet 1,956; was 589), x86 unattributed jumps 0 (ratchet 0) | memory: 7e42abff, e3a88015, b69cf6da, ac7f088a, 3b6d90bc, ee320108, 32fcaf7c, 0c46c0ba, b18b3e30, 95ef5a60, 1484df68, f21e1e22, 21c9d7c0, c9871a34, 7e1c3f30, 3961dd35, 60d1dde7, bc036ea8 (#828); constant time: 9c65918b, 5ddd45ae, dc502ec2, 1bac37e9, 8e95b5ee, 89cbabfd, 3f8cd2b8, ffe21dda, 82a0f8f4, e9e3eaa7 (#790), 59347380 (#791), 2fbca997 (#826), 57cb0628, a82152be, 8cf0b431, 7cf960f2, eb673974 |
| - | trusted reasons discharged into proof obligations | in progress | | | | | | |

## Review findings handed off (consensus and crash consistency)

A read of consensus/, node/voter.tl, val_glue.tl, pipe_cand.tl, pipe_glue.tl,
net/resolver.tl, net/bstore.tl and datadir v2's durability paths at
47b1a659, by the consensus and crash consistency lane. Line numbers are at
that commit. The durability bugs are fixed in this lane (pull requests
named below as they land); the rest go to the lane that owns the class.

| finding | where | owner |
|---|---|---|
| the block store is never fdatasynced (bs_sync has no caller) while vg_commit makes the state durable first and pipe_cand drops kept blocks once finalized | net/bstore.tl:713, node/val_glue.tl:5921-5956, node/pipe_cand.tl:281 | this lane (fix) |
| a failed ppc_keep (open, write, fdatasync) still hands the proposal to the voter; JOURNAL.cand's directory never fsynced; bs_sys_trunc unchecked (node_mc's known findings) | node/pipe_glue.tl:146,162,217, node/pipe_cand.tl:146,293 | this lane (fix) |
| the epoch state file is written without fsync and renamed without a directory fsync | consensus/epoch.tl:620-673 | this lane (fix) |
| the WAL ring's wrap guard lets a record overwrite the acknowledged, unmerged one before it (crashmc's known failing run) | store/v2_wal.tl:367-373 | this lane (fix) |
| every merge adoption reloads the whole index chain and sweeps every page on the finalize path (0.6-1.3 s CPU each at 75 GiB, docs/engine/disk3_profile.md) | store/v2_merge.tl:782-1030, store/v2.tl:4625 | perf: prune redundant work |
| every open zeroes the whole 8 MiB page bitmap though only v2_np bits are read (1.6 ms and 2,048 faults an open) | store/v2.tl:4856 | perf: prune redundant work |
| the verify fast path decodes the whole block again to read four header fields; certify's held arm looks the slot up twice; vt_find three times a pipelined proposal | node/voter.tl:1903-1910, 1996, node/pipe_glue.tl:94,183, node/pipe_cand.tl:266 | perf: prune redundant work |
| a pending verify verdict (U_STATE, U_TRIE, U_CAP) re-executes the block on every message until the view times out | node/voter.tl:1933, consensus/simplex.tl:1400 | perf: prune redundant work |
| served block-store reads re-checksum the whole record; catch-up writes each block twice; rv_cpy copies byte by byte (11x bs_mv); bs_open reads every header twice | net/bstore.tl:572-622,707, net/resolver.tl:481,2950,3079 | perf: prune redundant work |
| sx_on_vote searches the proposals twice; sx_copy and sx_eq go byte by byte on every digest; each sx_step round rescans the window | consensus/simplex.tl:376,385,1557,1628,1696,1705 | perf: prune redundant work |
| the clock read three times and mp_poll twice per finalization; raw clock_gettime syscalls on intake and cold-miss paths | node/val_glue.tl:5573,5641, node/voter.tl:324, store/r3_sys.tl:60 | perf: prune redundant work |
| each block copied about four times on the main thread (resolver ring, slot, tip copy freed right after, writer ring) and its header hashed twice | net/resolver.tl:921, node/voter.tl:514,1995, node/val_glue.tl:5518 | perf: static allocation on the block path |
| disk3 vetoes parallel verify on every block but its bundle still runs TL_PAR and warm-build workers; r3's worker count fixed at 4 | node/state_disk3.tl:1619, scripts/harness/tempo:342, node/state_disk3_r3.tl:350 | perf: auto-saturate worker pools |
| our votes for view v go out only after view v+1's block is verified or proposed in the same handler; the proposer fdatasyncs JOURNAL.cand (truncate plus append) before broadcasting; the vote journal appends with one fdatasync a 64-byte record (about 3 a view) | consensus/simplex.tl:1531,1615, node/pipe_cand.tl:281-298, drivers/sx_validator.tl:846 | consensus (no lane) |
| catch-up waits 100 ms after each Error answer before asking the next untried peer, one in flight per height | net/resolver.tl:1711,1773,2115 | consensus (no lane) |

## Perf: auto-saturate worker pools

Every pool's default comes from one module, src-tl/lib/layout.tl (prefix
ly_), linked after lib/mem.tl in every build list. At startup it reads the
affinity mask, each CPU's core (thread_siblings_list) and L3
(cache/index3/id), the cgroup's cpu.max and memory.max (and every
ancestor's) and MemTotal; each pool's own variable still overrides. The
validator prints one line at the end of node_start, e.g. on the bench node:
"layout: cpus=8 cores=8 l3=2 quota=- mem=24576Mc leader=0 adm=1 seal=-
pool=2-7 front=6 adms=1 r3=4 ... vsw=4 rcw=2 bsw=1" (a starred count is
a default of a pool this process did not start).

Hot roles: xe's intake reserves the leader's core and admission's on the
L3 with the most allowed cores (from 6 cores; at most a third of them),
pins both, and every forked worker narrows itself to the remaining CPUs
(ly_child); r3's workers also take the leader's core, which waits for them
at a block's close (TL_FULL_R3_ONL=0 keeps them off it).

| pool | where | was | now (n CPUs, f pool CPUs, m MiB) | override |
|---|---|---|---|---|
| RPC front workers | node/val_rpc.tl, xe/xe_in.tl | 2 (4 over a disk store) | f, 2..16 | TL_RPCW |
| xe admission | xe/xe_in.tl | 1, pinned to XE_TOPO's CPU 4 | 1, on its own core beside the leader's | TL_XE_ADM_PROC, TL_XE_ADM_CPU |
| r3 (full, xe) | store/state_r3.tl | build-time 4 (xe) / 2 (full) | n/2, 1..16, at most m / 6144 (xe) or 12288 (full) | TL_FULL_R3_W |
| r3 (disk3) | node/state_disk3_r3.tl | 4 | n/2, 1..16, at most m/4 / 1536 | TL_D3_R3_W |
| v2 roots | store/v2_root.tl | 8 | n, 1..16 | TL_V2_ROOTW |
| v2 import | store/v2_import.tl | its own sched_getaffinity | n, 1..32, at most m / 512 | TL_V2_WORKERS |
| TL_PAR (full validator) | node/val_glue.tl | n/4 (own probe) | n/4; 0 in an xe validator (below) | TL_PAR |
| verify senders | node/voter.tl | n/2 (own probe) | n/2, 1..16 | TL_VSW |
| recovery workers | node/val_glue.tl | 2 | n/4, 2..16 | W line (TL_RECW) |
| pipelined verifiers | drivers/node_follow.tl | 4 | n/2, 1..16 | O line |
| block-store writer | node/val_glue.tl | off | on from 4 CPUs | TL_BS_W |
| follower root pinning | node/import.tl imp_rc_pin | its own probe | ly_pin_nth | TL_RC |

Not changed here: TL_PARX (off by default, its own placement in
exec/par_ahead.tl), TL_NSEND (off by default; networked only, not
measurable on the lone bench), witness fetch jobs (network-bound), the xe
shard pool (not in the node). XE_TOPO's default table from the plan is
TPC's (xe/xe_topo.tl). Removed probes: v2_import.tl v2i_ncpu (trusted),
import.tl imp_rc_pin's own (trusted), voter.tl and val_glue.tl and
rpc_workers.tl popcounts: @trusted 1,100 -> 1,099.

Found on the way: xe/xe_nb.tl drops TL_PAR's default only at the first
proposal, after node/import.tl imp_px_init has read it, so an xe validator
without TL_PAR=0 in its environment ran TL_PAR workers and x3 ran no block
(x3_hot 0, 58,828 tx/s at 150k on the bench). val_glue's default is now 0
in an xe validator with TL_XE >= 3.

Bench (m4-metal-large AMS, EPYC 9254, 4,060 MHz all-core on CPUs 0-7 by
turbostat before every run; servers sv_dYjv5rE8wNqp7 and sv_zZOo0lK6OaKQY):
scripts/engine/xe_box.sh run, bloat1gf, tip20 at 150k offered, cold 60 s,
MEM_CAP=24G, TL_XE=3 TL_XE_SRC=1 TL_FULL_R3=1 TL_WARM_BUILD=0
TL_XE_ACCTS=262144 TL_RPC_HOLD=110000 TL_POOL_PENDING=120000; manual = main
c4ed2641 with today's best TL_PAR=0 TL_RPCW=8 TL_BS_W=1 TL_FULL_R3_W=4;
auto = the branch on c4ed2641 with no worker count in the environment.
Three code layouts per arm (TL_TEXT_PAD 0, 192, 384), arms interleaved.
Every run's chain imported all_ok by main's STATE_FILES=full validator
(FULL_R3=0); the branch's own full validator (its defaults) imported
ab8-auto-1 (blocks 1..345) and ab12-auto-1 (1..379) all_ok.

| node CPUs | manual tx/s (3 runs) | median | auto tx/s (3 runs) | median | |
|---|---|---|---|---|---|
| 0-7 (r3 on the leader's core, the default) | 111,016 / 107,340 / 111,692 | 111,016 | 119,029 / 111,461 / 110,370 | **111,461** | +0.4% |
| 0-11 (two CCDs; r3 on the pool's CPUs only) | 110,167 / 110,975 / 110,051 | 110,167 | 132,137 / 102,869 / 111,221 | **111,221** | +1.0% |

At 12 CPUs both arms build blocks at the selection cap (31,890 txs), so
the cadence, not the build, sets the rate. A bigger plan than
m4-metal-large was not available; 0-11 is the larger allotment on it.

Didn't pay (kept out):
- r3's workers on the pool's CPUs only, 8 CPUs: 102,567 / 105,706 /
  106,060 against 101,619 / 108,545 / 108,223 (-2.3% at the median, box
  sv_dYjv5rE8wNqp7). The leader's own work fell (exec less the root wait
  2.53 against 2.78 us/tx, pinned), but the root wait rose from 0.90-0.95
  to 1.55-1.61 us/tx: at a close the workers queued behind six polling
  front workers while the leader's core idled. On the leader's core too:
  0.94-1.05 us/tx.
- Front workers at nice 10 (TL_FW_NICE, removed), 8 CPUs, N=1: 101,940:
  the root wait fell to 0.92 us/tx and blocks grew to 31,890 txs, but the
  block interval rose to 299 ms (intake behind).

## Review findings handed off (resources and constant time)

From the resources and constant-time lane's reads at 47b1a659-ac7f088a.
Line numbers at those commits.

| finding | where | owner |
|---|---|---|
| no allocation in the run phase: a prototype making main's loop calls in drivers/sx_validator.tl run-phase roots took the validator's run_reach from 5,050 to 6,380 and alloc_in_run from 0 to 9 (61 at nd_alloc, nd_mmap, nd_mmap_shared, mem_alloc8, mpt_block, rv_sy_alloc, rv_dv_alloc, ax_new, kx_new) plus five 74s (np_take's np_ob[i] = mem_alloc8, vg_st_try and vg_sb_try's vt_fee_recipient stores); not landed here | drivers/sx_validator.tl main | perf: static allocation on the block path |
| sf_mmap_unmapped exempts `x = syscall6(9, ...)` whenever the function unmaps x anywhere, though st_mapat keeps the mapping on its success path, so a mapping escapes 61 | src-tl/tl0c/safety.tl sf_mmap_unmapped, store/state.tl st_mapat | perf: static allocation on the block path |
| rpc.tl's rs_mem (64 GiB) and evm.tl's ev_fh (8 GiB) are private mappings without MAP_NORESERVE, though rs_mem's comment says NORESERVE | node/rpc.tl, exec/evm.tl | perf: static allocation on the block path |
| mempool.tl mp_add and rpc_pool.tl pl_put regrow a slot without doubling and leave the old arena buffer behind | node/mempool.tl, node/rpc_pool.tl | perf: static allocation on the block path |
| store/v3_rt.tl maps its slabs at their maximum (34.4 GiB shared) whatever TL_V3_RT_MIB says, and never releases evicted pages | store/v3_rt.tl | perf: static allocation on the block path |
| TL_XE_ACCTS is read twice with different defaults (xin_acap 131,072, xi_amax 1,048,576) | xe/xe_in.tl, xe/xe_idx.tl | perf: prune redundant work |
| st_compact_par's st_shmap(tsz) is sized by a wadd-accumulated count no check bounds | store/state.tl | types: checked means no crash |
| dk_scalar_ok compares the private share a dealer sends with ep_cmp (returns at the first differing byte) and an early-return nonzero scan | consensus/dkg.tl:451-462, consensus/epoch.tl:144-156 | this lane: fixed, #790 |
| key loading decodes hex with branches or secret-indexed tables (node key from argv, BLS share file, enode key) | net/args.tl na_nib, drivers/sx_validator.tl vd_unhex, net/dpeers.tl dw_unhex/dw_tohex | this lane: fixed, #791 |
| error 215's four arena buffers regrown without doubling, each leaving the old buffer behind: mp_add, pl_put (once per transaction in the RPC pool), vg_bd_keep, oc_keep (escaped with @mem_grow) | node/mempool.tl, node/rpc_pool.tl, node/val_glue.tl, consensus/outcome.tl | perf: static allocation on the block path |
| rh_listen maps RH_BUF again whenever listening fails; fpx_init's partial-failure path; snap_load's fallback mapping sized by the snapshot file | node/rpc_http.tl, node/fpx.tl, node/snap.tl | perf: static allocation on the block path |
| BSS counted whole dominates the bounds (r3_pw is 16 GiB; 21.4 GB in the full-state validator); disk3's tables reach 1.5-3x their budget and evicted pages are never released | store/r3.tl, store/v3_rt.tl | perf: static allocation on the block path |

Light gate, bugrev/d3h_owner_wipe: it now runs only the nonce run with
destroys for seed 2 (`DESTROYS_ONLY=2 tests/node/state_disk3/run.sh 1 300`,
about 21 s locally against the whole suite before), and its edit drops only
d3h_commit's off 12: since 95c1d79b the call also tracks the ring pointer's
advance, and without it every sync rebuilt the tables, hiding the stale read.

## Lifecycle tokens: run-time flags and asserts they now prove

What the lifecycle lane's tokens prove that was a run-time flag, an assert
or only an implicit order before. None was erased: each sits on a per-block,
per-drain, per-merge or RPC path, not in a per-transaction loop the speed
lane measured (erasing the leader's flags paid 0.2-0.5%), so the run-time
checks stay as defence in depth.

- node/import.tl imp_body: `imp_tx_root_checked = 1` is reached only past a
  computed and compared transactions root (237 on the #782 shape). Per block.
- node/import.tl imp_header_alone -> imp_header_limits: the shared and general
  gas limit checks (and imp_hf_at at the header timestamp) run only for a
  header whose millis part (< 1000) was checked (TsOk). Per block. The
  reference has no local-clock bound on a header (reth's TimestampIsInFuture
  is pre-merge only; Tempo's application waits for the clock before voting,
  which node/voter.tl vt_node_certify does since #788), so none was added.
- consensus/simplex.tl sx_node_verify: the parent digest is one sx_parent_ok
  made (parent notarized or anchored, every view between nullified). Per
  proposal.
- consensus/certs.tl cct_got: a network certificate is counted and forwarded
  only after cwv_cert verified it (`@after`). Per certificate.
- drivers/node_follow.tl, drivers/rpc_call_check.tl do_block: all_ok counts a
  block only through fol_all_ok(RootOk) (the `e != ImpErr.StateRoot` conjunct
  now lives only in fol_root_ok); n_all_ok is AllOkN, written nowhere else;
  a deferred root that settles bad leaves the count only through its DefBad
  token (fol_root_bad -> fol_all_off). Per block, follower only.
- xe/xe_in.tl xin_pub_facts: the `gtx == 0` guard (8208c413) is required at
  compile time: xin_facts_gas takes a GasReady only xin_gas_ready makes. Per
  intake drain.
- xe/xe_x4.tl x4_take: t0 is x4_fin's FIN-post clock (unit X4Fin), not a
  caller's own; the `t0 == 0` test stays. Per block.
- node/handler.tl hd_aa (and handler_ft.tl hd_ftt_call, hd_ftf_post): the
  0x76 journal's writes run only between hd_tx_open and its drop or close,
  and hd_tx_open takes the checked AaChainOk and IntrOk; exec/tx.tl
  tz_tempo_tx_post takes ChainOk. Per transaction, but ghost parameters:
  zero bytes.
- node/sighash.tl recover_sender -> node/adm_fast.tl af_wpre: the front
  worker's stateless admission runs only past `rc != IfRes.Ok` (SenderOk,
  ghost). Per RPC transaction.
- node/adm_fast.tl af_admit, node/sighash.tl tx_keyid, node/mempool.tl mp_add:
  their verdicts are sealed (AfOk, KeyId, MpIn); rpc_tx.tl's `rx_kid_ok`
  is a KeyId. RPC and pool paths.
- node/voter.tl vt_apply, vt_set_tip: the slot is a link of vt_path's chain
  (unit VtLink: vt_link halts unless vt_chain[i] < VT_N), so their
  `s >= VT_N` guards are proven (kept). Per block.
- node/propose.tl pr_build, pr_build_retry, pr_seal, pr_seal_t: run only
  under the Build steps' grant (`@effect(build)`: pr_end, pp_xbuild,
  pp_xseal, pr_pipe_build, node_build's nbk_sealer). No flag. Per block.
- store/v2_merge.tl v2m_start, v2m_poll: v2m_tt_clean after v2m_fork,
  v2m_fork after v2r_ah_wait, v2m_adopt after v2m_reap, v2g_adopt after
  v2m_adopt (`@after`; v2g_adopt's generation check stays). Per merge.
- store/v2_wal.tl v2w_open, node/state_disk3.tl sb_store_load: v2w_recover
  after v2_open; d3c_open after d3_open; d3x_open after d3c_open (order only:
  v2_isopen and d3_store stay run-time checks). Open time.

Not proven yet, and why:

- A RootOk minted inside node/import.tl imp_execute1 (a validator's own
  verify, not only the follower's count) and a token for the deferred root
  (pp_st_defer -> pp_st_attach in pipe_st_full.tl and state_disk3_pipe.tl):
  imp_execute1 returns 0 for a compared root, a deferred one and build mode
  alike, so the deferred case needs its own value first (a behaviour change
  with val_full and snap gates). `sealed N = f == K;` (#911) is the form to
  use once it has one; ImpErr also needs an Ok variant to come under 237.
- SenderOk for the pool's other sender makers (rpc_pool.tl pl_sc_take,
  pl_claim_take, pl_rec_take, propose.tl's recovery workers) and the
  admission steps mp_add, pl_admit, af_admit, ak_take: tl0c holds one
  validator per sealed type, so it needs a maker list.
- xe_adm_one -> xe_tx: records cross processes through the rings and the
  slab, so an admitted-record token needs a sealed predicate over shared
  memory. lc2/xe-3 (unit XeTxWo for xe_seen_fix) adds 11 bytes to xe_batch's
  per-transaction loop and waits on an N>=3 A/B.
- The datadir's open, flush and close as a session: the open store is
  process-wide state and tokens cannot live in globals (122); b1dd9c68 stays
  the run-time case bugrev/v2_meta_reopen.
- The whole block typestate (selected -> built -> sealed -> finalized ->
  committed): pr_build and vt_apply return 0 on success, slots can be 0 and
  state_commit's result is dropped, so it needs real tokens (success-coded
  sealed types may fit pr_build and vt_apply) and an all_ok import plus an
  A/B, since vt_apply and finalization run per block.
- tl0c's register choice counts ghost parameters (gen.tl rc_np is fn_np), so
  a ghost that takes a function past three parameters moves its locals.
- 31 `@ignore` sites of 237 treat a non-Ok IfRes as absent (exec/tempo.tl
  tp_if_code, exec/node_adapter.tl fk_if_account, node/propose.tl's nonce
  reads, node/rpc_call.tl, node/rpc_override.tl): each owner should confirm
  that a failure there means absent.
- A pipelined verifier child (drivers/node_follow.tl pipe_end) exits without
  root_eof; whether it can end with a root still deferred is not checked.

<!-- end: docs/TYPES_LEDGER.md; add new rows and sections above this line -->
