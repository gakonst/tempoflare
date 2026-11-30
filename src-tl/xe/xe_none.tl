// xe_none.tl: the xe hooks of every build that does not link xe's files
// (node/sources.sh links it unless STATE_FILES=xe): node/import.tl's plain
// build branch asks xe_run_tx first and runs exec_tx on XE_PASS
// (node/iface.tl), which this stub always answers, so execution is exactly
// the generic path's. A STATE_FILES=xe build links src-tl/xe/xe.files,
// whose src-tl/xe/xe_nb.tl defines them (docs/engine/xe_m1.md).

@deterministic;

@total fn xe_init() -> u64 { return 0; }
@total @span(a20, 20) fn xe_seed(a20: u64) -> u64 { return 0; }
@total fn xe_block_begin(t0: u64, n: u64, env: u64, ok: u64) -> u64 { return 0; }
@total fn xe_run_tx(k: u64, t: u64, env: u64) -> u64 { return XE_PASS; }
@total fn xe_after(k: u64, s: u64) -> u64 { return 0; }
@total fn xe_owns(k: u64) -> u64 { return 0; }
@total fn xe_leave() -> u64 { return 0; }
@total fn xe_summary() -> u64 { return 0; }
@total fn xe_hot_base() -> u64 { return 0; }
@total fn xe_hot_skip() -> u64 { return 0; }
// node/voter.tl vt_apply, around a block's imp_execute: xe/xe_x3v.tl's
// verify path (TL_XE_VERIFY=1)
@total fn xe_vfy_begin(hdr: u64) -> u64 { return 0; }
@total fn xe_vfy_end(e: u64) -> u64 { return 0; }
// node/import.tl's build: the receipts root by xe's ordered trie (xe_pipe.tl); 0 here: trie_root
@total @span(out, 32) fn xe_rroot(out: u64) -> u64 { return 0; }
// node/voter.tl: a block finalized (its digest); xe_pipe.tl's frees the refs of
// xe's sealed block with that digest
@total @span(d32, 32) fn xe_fin_note(d32: u64) -> u64 { return 0; }
// node/voter.tl: a finalized block's kept hashes from xe's records (xe_pipe.tl); none here
@total @span(d32, 32) fn xe_fin_hx(d32: u64) -> u64 { return 0; }
// node/val_glue.tl node_start's startup call: xe's buffers mapped before the
// forks (src-tl/xe/xe_glue.tl xe_warm); nothing without xe.
@init @total fn xe_warm() -> u64 { return 0; }
