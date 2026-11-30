// The pipelined propose (W3, docs/ENGINE.md section 3 item 3): block N + 1
// executes on N's post-state while N's state root is computed by the store
// (pp_st_defer / pp_st_ready / pp_st_attach / pp_st_drop; node/pipe_st_full.tl
// is the STATE_FILES=full test fake that roots at once, the disk2 one roots
// in another process, disk3's in r3's workers: node/state_disk3_pipe.tl),
// and pp_st_rename, the overlay's digest d' -> d (node/pipe_st_sf.tl over
// node/state_full.tl for full and disk2, node/state_disk3_pipe.tl for
// disk3). Linked only into builds with PIPE_PROPOSE=1
// (scripts/node-devnet/build-validator.sh, scripts/node-build/build.sh) and
// on at run time with TL_PIPE=1: the shipped full validator links
// node/val_glue_prop.tl in its place, byte-identical to a build without it.
//
// pp_propose(parent, view, ts_ms, out) in place of vt_node_propose:
//   a. a pending block A (executed on parent, provisionally sealed as d'_A,
//      root posted): go to c; a pending block on another parent is dropped
//      (pp_st_drop, its overlay and its candidate slot), then b.
//   b. A built on parent as today but with its state root deferred
//      (node/import.tl imp_b_defer: no state root in imp_execute1, receipts
//      staged in imp_rq), its receipts root and bloom (imp_rq_roots) and
//      transactions root (pr_root) computed at once; pp_st_defer posts its
//      root with the block still open (where build mode computes it), then
//      it is provisionally sealed: zero state root, its own digest d'_A,
//      kept in the candidate table as verified and as overlay d'_A.
//   c. B executed on d'_A (the selection reads A's post-state, so A's
//      transactions are skipped by their nonces) with timestamp
//      pp_next_ts(ts_A), the BLOCKHASH ring holding the real chain below A
//      and nothing at A: a transaction that reads A's hash (BLOCKHASH, or
//      the EIP-2935 history contract: exec/tempo.tl tp_bh_guard) makes B
//      execute again in e, on d_A. B is not sealed yet.
//   d. pp_st_attach(A) gives A's state root; the real header with this
//      call's consensus context gives d_A; the candidate slot (its bytes
//      become the real block's) and the overlay (pp_st_rename) are renamed
//      d'_A -> d_A, never their state; d_A goes into the BLOCKHASH ring.
//   e. B's EIP-2935 history slot (A's provisional hash) is rewritten with
//      d_A, then pp_st_defer(B) and B's provisional seal on d_A: B is the
//      pending block, parked.
//   f. d_A is returned.
// Whatever it does not handle goes to vt_node_propose as before (the
// pipeline idles that block): a deferred build that struck a transaction
// or executed none, a BLOCKHASH miss of an older block, a provisional seal
// that failed, extra data the caller does not vouch for (pp_xok),
// vt_self_check.
//
// Extra data. A block's header extra data is this call's, like the rest
// of its consensus context: the real seal (d) builds the header with the
// vt_extra the call was given. Execution reads it only in an epoch's
// boundary block (the DKG outcome: exec/node_adapter.tl na_committee), so
// a caller whose extra data is not an outcome (node/pipe_glue.tl: our own
// DKG dealer log, which vg_can_log puts only below the boundary) sets
// pp_xok = 1 and the pipeline carries it; any other stays the old path.
// A block executed ahead was selected under the budget its call's extra
// data left (node/propose.tl pr_budget: PR_CAP - 65536 - vt_extra_n);
// sealed with more extra data than that, it still fits while the extra
// data is at most MAX_EXTRA (10 KiB, what node/import.tl lets a block
// carry) and the header's other fields under the 65536 bytes left, else it
// is dropped and built again (pp_fits). Without this a lone validator
// restarted mid-epoch (whose replay of its block store does not mark its
// log as on chain, so it proposes the log again until a block carrying it
// is finalized: two blocks) built those blocks the old way, and on a pool
// those two blocks drained, no block after the restart was deferred.
//
// Each block in flight is a BlockPipe token (docs/TYPESTATE.md): Executed
// (the block open, its receipts and transactions roots in its record) ->
// Posted (root deferred, provisional digest) -> Attached -> Sealed (real
// digest) -> done, with an end from each state but the last. A root is
// posted only from an Executed, which only pp_exec makes, after
// imp_execute returned (exec_par_sync joined its forked workers), so a
// root posted before the execution's workers are joined does not compile.
// The pending block waits between calls parked in pp_tok as Posted.
// Each serial stage's budget (us per transaction: the target and the
// ratchet a box run must stay under) is the @budget attribute on its
// function (pp_xbegin, pp_xbuild, pp_post, pp_attach, pp_seal, pp_done),
// checked by scripts/engine/budget.py: docs/engine/budgets.md.

@deterministic;

const PP_REAL = 0;                 // pp_exec: on a real parent
const PP_PROV = 1;                 // pp_exec: on the pending block's provisional digest
enum PpErr {
    Ok,                 // pp_xbuild: the block is open
    Skip,               // pp_xbuild: a transaction was struck (rewound)
    Bh,                 // pp_xbuild: a parent's hash was read before it was known (rewound)
    None,               // pp_xbuild: nothing was selected (rewound)
    Exec,               // pp_xbuild: another import code (rewound)
}
const PP_E_STORE = 98;             // vt_propose_code: the store lost a deferred root
const PP_HIST_N = 8191;            // EIP-2935 HISTORY_SERVE_WINDOW
// pp_why: why the last call left its block to vt_node_propose
const PP_W_OFF = 1;                // the pipeline off, or vt_self_check
const PP_W_EXTRA = 2;              // extra data the caller does not vouch for (pp_xok 0)
const PP_W_BEGIN = 3;              // the selection failed (pr_begin)
// 3 + a PpErr: the deferred build was rewound (4 struck, 5 a
// BLOCKHASH miss, 6 nothing selected: an empty pool, 7 another import code)
const PP_W_POST = 8;               // the provisional seal failed

var pp_ready: u64;
var pp_on: u64;                    // TL_PIPE=1
var pp_tsstep: u64;                // TL_PIPE_TS=<ms>: the next block's timestamp is the last one's plus that (tests); 0: max(now, last + 1)
var pp_k_on: [u8; 16] = "TL_PIPE=";
var pp_k_ts: [u8; 16] = "TL_PIPE_TS=";
var pp_tok: [u64; 1];              // the pending (Posted) block's token, 0 none
var pp_bhre: u64;                  // c: the next block read the pending block's hash (execute again in e)
var pp_real: [u8; 32];             // imp_b_preal's 32 bytes: a real parent's digest
var pp_hbuf: [u8; 96];             // pp_xhist: address, slot, value

// Each block's record, slot q (0 or 1: the pending block and the next).
var pp_dg: [u8; 64];               // provisional digest d'
var pp_pd: [u8; 64];               // parent digest (real)
var pp_nm: [u64; 2];               // number
var pp_tm: [u64; 2];               // header timestamp (ms)
var pp_ns: [u64; 2];               // transactions
var pp_sl: [u64; 65536];           // their mempool slots (PR_MAXTX each)
var pp_tx: [u8; 64];               // transactions root
var pp_rc: [u8; 64];               // receipts root
var pp_bm: [u8; 512];              // logs bloom
var pp_gs: [u64; 2];               // gas used
var pp_rt: [u8; 64];               // its state root (attached)
var pp_lc: [u64; 2];               // 1: rooted at once (the store did not defer)
var pp_ph: [u8; 64];               // its parent record (node/import.tl imp_p_*)
var pp_ps: [u8; 64];
var pp_fr: [u8; 64];               // its beneficiary (vt_fee_recipient, 20 of 32: pr_fee_own's from T14)
var pp_pn: [u64; 2];
var pp_pm: [u64; 2];
var pp_pgl: [u64; 2];
var pp_pgu: [u64; 2];
var pp_pbf: [u64; 2];
var pp_pex: [u64; 2];
var pp_pbu: [u64; 2];
var pp_xn: [u64; 2];               // vt_extra_n when it was selected (its budget left that much)
var pp_ms: [Millis; 2];               // its build's ms (pr_ms), selection's and execution's
var pp_mss: [u64; 2];
var pp_msx: [u64; 2];
var pp_stg: [u64; 12];             // its pr_stg (PR_G_N each)
var pp_fl: [u64; 2];               // 1: its build stopped at a size or deadline cap (pp_capn: the pool held a block's worth)

// Counters (the glue's PP line, the drivers' summaries).
var pp_n_piped: u64;               // blocks returned that executed in an earlier call
var pp_n_fresh: u64;               // blocks built and sealed in one call (step b)
var pp_n_pre: u64;                 // next blocks executed ahead and posted (step c)
var pp_n_reexec: u64;              // next blocks executed again on the real parent hash (BLOCKHASH)
var pp_n_drop: u64;                // pending blocks dropped (the next call on another parent)
var pp_n_idle: u64;                // calls left to vt_node_propose
var pp_n_local: u64;               // blocks the store rooted at once (pp_st_defer refused)
var pp_last_piped: u64;            // the last block returned: 1 executed in an earlier call
var pp_last_pre_ms: Millis;           // the next block's execution ahead (ms, step c)
var pp_last_wait_us: u64;          // pp_st_attach's wait for the last block's root (us)
var pp_last_seal_us: u64;          // its real seal (us)
var pp_last_nt: u64;               // the next block's transactions (0: none pending)
var pp_last_full: u64;             // the next block stopped at a size or deadline cap (pp_fl; 0: not, or none pending)
var pp_n_empty: u64;               // calls with nothing to select (an empty pool), left to vt_node_propose
var pp_why: u64;                   // why the last call left its block to vt_node_propose (PP_W_*), 0 it did not
var pp_xok: u64;                   // the caller's extra data (vt_extra) is not an outcome: the pipeline carries it (see above)
// The serial thread's time in the last pp_propose call, by stage (us; the
// glue's PP line): the selections (pp_xbegin: the parent's state and
// pr_select), the executions with their transactions and receipts roots
// (pp_xbuild), the deferrals (pp_st_defer), the provisional seals
// (pp_xseal), and the whole call. A fresh call (step b) counts two blocks'
// selection, execution, deferral and provisional seal; a piped one one.
var pp_c_sel: u64;
var pp_c_exe: u64;
var pp_c_dfr: u64;
var pp_c_psl: u64;
var pp_c_call: u64;
var pp_n_hx: u64;                  // sealed blocks whose transaction hashes were kept for their finalization (pp_hx)
var pp_hxh: [u8; 2097152];         // two sealed blocks' transaction hashes (PR_MAXTX each; pp_hx)
var pp_hxd: [u8; 64];              // their digests
var pp_hxnum: [u64; 2];            // their numbers
var pp_hxn: [u64; 2];              // their transactions + 1 (0: none kept)

// ---- the legacy steps (node/propose.tl, node/import.tl, store/state.tl and
// node/state_full.tl are @legacy, not checked yet) ----
session Build {
    -> Selected by pp_xbegin;
    Selected -> by pp_xbuild;
}
@budget(stage=select, us_tx=0.5, ratchet=16, field=PP.sel_us|P.s*1000, per=PP.nt)
@budget(stage=select.merge, us_tx=0.3, ratchet=12.5, field=P.merge_us, per=PP.nt)
@budget(stage=select.cls, us_tx=0.1, ratchet=4.0, field=P.cls_us, per=PP.nt)
@budget(stage=select.pick, us_tx=0.1, ratchet=0.9, field=PP.sel_us-P.cls_us-P.merge_us|P.s*1000-P.cls_us-P.merge_us, per=PP.nt)
@span(parent, 32) fn pp_xbegin(parent: u64, view: View, ts_ms: Millis) -> Selected { return pr_begin(parent, view, ts_ms); }
@budget(stage=execute, us_tx=5.0, ratchet=26, field=PP.exe_us|P.x*1000, per=PP.nt)
@after(pr_fee_own) @grant(build) @trusted("node/propose.tl's pr_build with node/import.tl's imp_b_defer (@legacy, not checked yet): pr_begin's selection executed with no state root, then its transactions root (pr_root) and receipts root and bloom (imp_rq_roots over imp_rq_buf, mapped here when no verifier did), and pr_end's work-per-transaction estimate (pr_xns, pr_zns) updated from it; 0 with the block open, else a PP_E_* code with the state rewound") fn pp_xbuild(b: Selected, view: View) -> PpErr {
    if imp_rq_buf == 0 {
        imp_rq_buf = mmap(IMP_RQ_CAP);
    }
    let ts = pr_b_ts;
    if pr_nsel == 0 {
        vt_rewind();
        return PpErr.None;
    }
    imp_b_defer = 1;
    let e = pr_build(ts, view);
    imp_b_defer = 0;
    if e != 0 {
        let bh = 0;
        if if_bh_miss == 1 || tp_bh_hit == 1 {
            bh = 1;
        }
        tp_bh_hit = 0;
        vt_rewind();
        if bh == 1 {
            return PpErr.Bh;
        }
        return PpErr.Exec;
    }
    if pr_skipped > 0 || pr_nsel == 0 {
        vt_rewind();
        return PpErr.Skip;
    }
    if pr_root(ts, view) != 0 || imp_rq_roots(imp_rq_buf, imp_rq_cnt, bufaddr(pr_rr), bufaddr(pr_bl)) != 0 {
        vt_rewind();
        return PpErr.Exec;
    }
    hd_zero(bufaddr(pr_sr), 32);
    // the build's work per transaction, kept as pr_end keeps it (without
    // the state root, which is the store's here), so the next selection's
    // cap (pr_selcap) fits the deadline rather than staying PR_COLD
    let ms = imp_now_ms() - pr_t0;
    if (pr_nsel >= PR_EST_MIN || (pr_selcap > 0 && pr_selcap < PR_COLD && pr_nsel * 8 >= pr_selcap * 7)) {
        let xs = pr_ms_exec * 1000000 / pr_nsel;
        let zs = 0;
        if ms > pr_ms_sel + pr_ms_exec {
            zs = (ms - pr_ms_sel - pr_ms_exec) * 1000000 / pr_nsel;
        }
        if pr_xns == 0 {
            pr_xns = xs;
            pr_zns = zs;
        } else {
            pr_xns = (pr_xns * 3 + xs) / 4;
            pr_zns = (pr_zns * 3 + zs) / 4;
        }
    }
    return PpErr.Ok;
}
@after(pr_fee_own) @grant(build) @trusted("node/propose.tl's pr_seal of the open block under node/import.tl's imp_b_defer (@legacy, not checked yet): kept verified with its overlay and the state left at it (pr_fx_kid); 1 when sealed with its overlay, else 0") fn pp_xseal(parent: u64, ts: Millis, view: View, out: u64) -> u64 {
    imp_b_defer = 1;
    pr_fx_kid = 1;
    pr_skipped = 0;
    let v = pr_seal(parent, ts, view, out);
    pr_fx_kid = 0;
    imp_b_defer = 0;
    if v != 1 || ovl_has(out) != 1 {
        return 0;
    }
    return 1;
}
// node/propose.tl's pr_block: the block of pr_sel on the parent record into pr_buf; its length.
@after(pr_fee_own) fn pp_xblock(ts: Millis, view: View, sr32: u64, txr32: u64, rr32: u64, bloom: u64, gas: Gas) -> u64 { return pr_block(ts, view, sr32, txr32, rr32, bloom, gas); }
@span(parent, 32, out, 32) fn pp_xpropose(parent: u64, view: View, ts_ms: Millis, out: u64) -> u64 { return vt_node_propose(parent, view, ts_ms, out); }
@trusted("store/state.tl's state_sload / state_sstore (@legacy, not checked yet) on pp_hbuf (96 bytes): the open block's EIP-2935 history slot (num - 1) % 8191 rewritten from old32 to new32 when it holds old32; 1 when rewritten") fn pp_xhist(num: u64, old32: u64, new32: u64) -> u64 {
    let a = bufaddr(pp_hbuf);
    let k = a + 32;
    let v = a + 64;
    hd_zero(a, 96);
    // 0x0000F90827F1C53a10cb7A02335B175320002935 (node/propose.tl pr_dk_fix)
    store64(a, 0x3ac5f12708f90000);
    store64(a + 8, 0x53175b33027acb10);
    store64(a + 12, 0x3529002053175b33);
    let x = (num - 1) % PP_HIST_N;
    store8(k + 30, x >> 8);
    store8(k + 31, x & 255);
    if state_sload(a, k, v) == IfRes.Ok && mem_eq(v, old32, 32) == 1 {
        state_sstore(a, k, new32);
        return 1;
    }
    return 0;
}
// The state root into the 32 bytes at out32 (store/state.tl state_root); 0 ok.
@span(out32, 32) fn pp_xroot(out32: u64) -> u64 {
    if state_root(out32) != IfRes.Ok {
        return 1;
    }
    return 0;
}
// The first n bytes of node/propose.tl's pr_buf; halts on n > PR_CAP.
@span(return, n) fn pp_xbytes(n: u64) -> u64 {
    return mem_sl(pr_bufm(), PR_CAP, 0, n);
}
fn pp_xbuf(p: u64, n: u64) -> u64 {
    if n > PR_CAP || pr_buf == 0 {
        rt_fatal(70);
        return 0;
    }
    mem_copy(pr_buf, p, n);
    pr_p = n;
    return 0;
}

// ---- a block's record ----

@total fn pp_r(r: u64) -> u64 {
    if r > 1 {
        return 1;
    }
    return r;
}

// The parent record (imp_p_*) into slot r (load 0) or out of it (load 1).
fn pp_prec(r: u64, load: u64) -> u64 {
    let q = pp_r(r);
    if load == 0 {
        mem_copy(bufaddr(pp_ph) + 32 * q, imp_p_hash, 32);
        mem_copy(bufaddr(pp_ps) + 32 * q, imp_p_state_root, 32);
        pp_pn[q] = imp_p_number;
        pp_pm[q] = imp_p_ms;
        pp_pgl[q] = imp_p_gas_limit;
        pp_pgu[q] = imp_p_gas_used;
        pp_pbf[q] = imp_p_base_fee;
        pp_pex[q] = imp_p_excess;
        pp_pbu[q] = imp_p_blob_used;
        if vt_fee_recipient != 0 {
            mem_copy(bufaddr(pp_fr) + 32 * q, vt_fee_recipient, 20);
        }
        return 0;
    }
    imp_have_parent = 1;
    mem_copy(imp_p_hash, bufaddr(pp_ph) + 32 * q, 32);
    mem_copy(imp_p_state_root, bufaddr(pp_ps) + 32 * q, 32);
    imp_p_number = pp_pn[q];
    imp_p_ms = pp_pm[q];
    imp_p_gas_limit = pp_pgl[q];
    imp_p_gas_used = pp_pgu[q];
    imp_p_base_fee = pp_pbf[q];
    imp_p_excess = pp_pex[q];
    imp_p_blob_used = pp_pbu[q];
    // the next block's selection (pr_fee_own on this one's post-state) may
    // have set another beneficiary since this one executed
    if vt_fee_recipient != 0 {
        mem_copy(vt_fee_recipient, bufaddr(pp_fr) + 32 * q, 20);
    }
    return 0;
}

// The selection (pr_sel, pr_nsel) into slot r (load 0) or out of it (1).
fn pp_psel(r: u64, load: u64) -> u64 {
    let q = pp_r(r);
    let n = pr_nsel;
    if load == 1 {
        n = pp_ns[q];
    }
    if n > PR_MAXTX {
        n = PR_MAXTX;
    }
    let k = 0;
    while k < n && k < PR_MAXTX fuel PR_MAXTX {
        if load == 0 {
            pp_sl[q * PR_MAXTX + k] = pr_sel[k];
        } else {
            pr_sel[k] = pp_sl[q * PR_MAXTX + k];
        }
        k = k + 1;
    }
    if load == 0 {
        pp_ns[q] = n;
    } else {
        pr_nsel = n;
    }
    return 0;
}

// The block just executed (pr_*, the parent record) into slot r.
fn pp_keep(r: u64, parent: u64) -> u64 {
    let q = pp_r(r);
    pp_psel(q, 0);
    pp_prec(q, 0);
    mem_copy(bufaddr(pp_pd) + 32 * q, parent, 32);
    pp_nm[q] = wadd(imp_p_number, 1);
    pp_tm[q] = pr_b_ts;
    mem_copy(bufaddr(pp_tx) + 32 * q, bufaddr(pr_txroot), 32);
    mem_copy(bufaddr(pp_rc) + 32 * q, bufaddr(pr_rr), 32);
    mem_copy(bufaddr(pp_bm) + 256 * q, bufaddr(pr_bl), 256);
    pp_gs[q] = pr_gas;
    pp_lc[q] = 0;
    pp_xn[q] = vt_extra_n;
    pp_ms[q] = wsub(imp_now_ms(), pr_t0);
    pp_mss[q] = pr_ms_sel;
    pp_msx[q] = pr_ms_exec;
    let g = 0;
    while g < PR_G_N && g < 6 fuel 6 {
        pp_stg[q * 6 + g] = pr_stg[g];
        g = g + 1;
    }
    return 0;
}

// Slot q's parent is the real block d32 (root at root32) now.
fn pp_reparent(r: u64, d32: u64, root32: StateRoot) -> u64 {
    let q = pp_r(r);
    mem_copy(bufaddr(pp_pd) + 32 * q, d32, 32);
    mem_copy(bufaddr(pp_ph) + 32 * q, d32, 32);
    mem_copy(bufaddr(pp_ps) + 32 * q, root32, 32);
    return 0;
}

// ---- the lifecycle ----
session BlockPipe {
    -> Executed by pp_exec;
    Executed -> Posted by pp_post;
    Posted -> Attached by pp_attach;
    Attached -> Sealed by pp_seal;
    Sealed -> by pp_done;
    Executed -> by pp_drop_x;
    Posted -> by pp_drop_p;
    Posted -> by pp_step;
    Executed: pp_fix;
    Posted: pp_fits;
    Posted -> by pp_park;
    -> Posted by pp_unpark;
    parks pp_tok;
}

@total fn pp_park(p: Posted) -> u64 { pp_tok[0] = p; return 0; }
@total fn pp_unpark() -> Posted { let c = pp_tok[0]; pp_tok[0] = 0; return c; }

// The record slot of a token's value (slot + 1).
@total fn pp_slot(t: u64) -> u64 {
    if t == 2 {
        return 1;
    }
    return 0;
}

// The block on parent executed into slot r with its state root deferred
// (mode PP_REAL: parent is a real block, its hash known to the build;
// PP_PROV: the pending block's provisional digest, whose hash no
// BLOCKHASH may see). Executed with the block open, else 0 with the state
// rewound (pp_bhre 1 when it read a parent's hash not known yet).
@span(parent, 32) fn pp_exec(r: u64, parent: u64, view: View, ts: Millis, mode: u64) -> Executed {
    let q = pp_r(r);
    pp_bhre = 0;
    imp_b_preal = 0;
    if mode == PP_PROV && mp_live == 0 {
        pr_fee_own(ts, 0);         // no block: no beneficiary to resolve (pp_xbegin resolves it on every other path)
        return 0;
    }
    if mode == PP_REAL {
        mem_copy(bufaddr(pp_real), parent, 32);
        imp_b_preal = bufaddr(pp_real);
    } else {
        imp_b_defer = 1;           // pr_at_parent puts no provisional hash into the BLOCKHASH ring
    }
    let t0 = imp_now_us();
    let c0 = pp_capn();
    let b = pp_xbegin(parent, view, ts);
    imp_b_defer = 0;
    vt_n_propose = wsub(vt_n_propose, 1);    // counted once per block returned (pp_step)
    let t1 = imp_now_us();
    pp_c_sel = wadd(pp_c_sel, wsub(t1, t0));
    if b == 0 {
        imp_b_preal = 0;
        pp_why = PP_W_BEGIN;
        return 0;
    }
    let e = pp_xbuild(b, view);
    imp_b_preal = 0;
    pp_c_exe = wadd(pp_c_exe, wsub(imp_now_us(), t1));
    if e != PpErr.Ok {
        pp_why = wadd(PP_W_BEGIN, e);
        if e == PpErr.Bh {
            pp_bhre = 1;
        }
        return 0;
    }
    pp_keep(q, parent);
    pp_fl[q] = 0;
    if pp_capn() != c0 {
        pp_fl[q] = 1;
    }
    return wadd(q, 1);
}

// The builds that stopped at a size or deadline cap so far: selections
// that stopped at their time-fitted cap (pr_selcap) or with the block
// full (gas or bytes), and transactions the build deadline cut
// (node/propose.tl vt_n_sel_cap, vt_n_sel_full, vt_n_build_cut).
fn pp_capn() -> u64 {
    return wadd(wadd(vt_n_sel_cap, vt_n_sel_full), vt_n_build_cut);
}

// The pending block's header timestamp (ms), 0 with none pending.
fn pp_pend_ms() -> Millis {
    let t = pp_tok[0];
    if t == 0 {
        return 0;
    }
    return pp_tm[pp_slot(t)];
}

// 1 when the pending block stopped at a size or deadline cap (pp_fl).
fn pp_pend_full() -> u64 {
    let t = pp_tok[0];
    if t == 0 {
        return 0;
    }
    return pp_fl[pp_slot(t)];
}

// The open block's root posted (pp_st_defer; one the store refuses is
// rooted here at once) and the block sealed provisionally on parent (its
// real digest): Posted, else 0 with its root dropped and the state
// rewound.
@budget(stage=post, us_tx=0.5, ratchet=0.35, field=PP.dfr_us+PP.psl_us, per=PP.nt)
@after(pr_fee_own) fn pp_post(x: Executed, parent: u64, view: View) -> Posted {
    let q = pp_slot(x + 0);
    let num = pp_nm[q];
    let t0 = imp_now_us();
    let dr = pp_st_defer(num);
    let t1 = imp_now_us();
    pp_c_dfr = wadd(pp_c_dfr, wsub(t1, t0));
    if dr != 0 {
        if pp_xroot(bufaddr(pp_rt) + 32 * q) != 0 {
            vt_rewind();
            return 0;
        }
        pp_lc[q] = 1;
        pp_n_local = wadd(pp_n_local, 1);
    }
    pp_psel(q, 1);
    pp_prec(q, 1);
    mem_copy(bufaddr(pr_txroot), bufaddr(pp_tx) + 32 * q, 32);
    mem_copy(bufaddr(pr_rr), bufaddr(pp_rc) + 32 * q, 32);
    mem_copy(bufaddr(pr_bl), bufaddr(pp_bm) + 256 * q, 256);
    pr_gas = pp_gs[q];
    let t2 = imp_now_us();
    // its transactions kept as their bytes (node/codec.tl dec_lazy): the
    // seal reads the header alone
    let dl = dec_lazy;
    dec_lazy = 1;
    let sv = pp_xseal(parent, pp_tm[q], view, bufaddr(pp_dg) + 32 * q);
    dec_lazy = dl;
    if sv != 1 {
        pp_c_psl = wadd(pp_c_psl, wsub(imp_now_us(), t2));
        if pp_lc[q] == 0 {
            pp_st_drop(num);
        }
        state_abort();
        vtx_ovl_drop(bufaddr(pp_dg) + 32 * q);
        pp_vt_forget(bufaddr(pp_dg) + 32 * q);
        vt_rewind();
        return 0;
    }
    // its execution's receipts kept for its finalization (the RPC's;
    // renamed with the block at its real seal), which otherwise executes
    // it again for them (node/voter.tl vt_fin_ovl)
    vt_rx_save(bufaddr(pp_dg) + 32 * q, 3);
    pp_c_psl = wadd(pp_c_psl, wsub(imp_now_us(), t2));
    pp_rxk();
    return x;
}

// pp_post's Posted: only after vt_rx_save kept the block's receipts (a
// pipelined block whose receipts were not kept was executed a second time
// at its finalization when the RPC is on: 14 us a transaction on the Hand).
@after(vt_rx_save) @total fn pp_rxk() -> u64 {
    return 1;
}

// The pending block's root from the store: Attached, else 0 with the block
// dropped (and any open block aborted).
@budget(stage=attach, us_tx=0.3, ratchet=5.3, field=P.root_us, per=P.t)
@budget(stage=attach.wait, us_tx=0.0, ratchet=0.5, field=PD.wait_us, per=P.t)
@budget(stage=attach.keep, us_tx=0.2, ratchet=3.9, field=PD.keep_us, per=P.t)
fn pp_attach(p: Posted) -> Attached {
    let q = pp_slot(p + 0);
    let t0 = imp_now_us();
    let e = 0;
    if pp_lc[q] == 0 {
        // node/pipe_cand.tl's test kill 3, for every store backend: the
        // pending block's root being attached (on disk2 the sealer may
        // still be rooting it)
        ppc_die(3, pp_nm[q]);
        e = pp_st_attach(pp_nm[q], bufaddr(pp_rt) + 32 * q);
    }
    pp_last_wait_us = wsub(imp_now_us(), t0);
    if e != 0 {
        state_abort();
        vtx_ovl_drop(bufaddr(pp_dg) + 32 * q);
        pp_vt_forget(bufaddr(pp_dg) + 32 * q);
        return 0;
    }
    return p;
}

// The pending block sealed for real with this call's consensus context
// (view): its header, its digest d at out, the candidate slot (its bytes
// become the real block's) and the overlay renamed from d', and d in the
// BLOCKHASH ring. Sealed, else 0 with the block dropped (and any open
// block aborted).
@budget(stage=seal, us_tx=1.0, ratchet=0.55, field=P.seal_us, per=P.t)
@after(pr_fee_own) @grant(decode) @span(out, 32) fn pp_seal(ro: Attached, view: View, out: u64) -> Sealed {
    let q = pp_slot(ro + 0);
    let t0 = imp_now_us();
    let dq = bufaddr(pp_dg) + 32 * q;
    let ok = 0;
    let s = vt_find(dq);
    if s < VT_N && vt_st[s] == VtSt.Valid {
        pp_psel(q, 1);
        pp_prec(q, 1);
        let len = pp_xblock(pp_tm[q], view, bufaddr(pp_rt) + 32 * q, bufaddr(pp_tx) + 32 * q, bufaddr(pp_rc) + 32 * q, bufaddr(pp_bm) + 256 * q, pp_gs[q]);
        let de = 1;
        if len <= PR_CAP {
            // the header alone is read (node/codec.tl dec_lazy)
            let dl = dec_lazy;
            dec_lazy = 1;
            de = vt_decode(pp_xbytes(len), len);
            dec_lazy = dl;
        }
        if de == 0 {
            let hdr = fld(0, 0);
            let e = imp_header_alone(hdr);
            if e == 0 && imp_have_parent == 1 {
                e = imp_header_parent(hdr);
            }
            if e == 0 && vt_find(bufaddr(imp_hash)) >= VT_N && pp_st_rename(dq, bufaddr(imp_hash)) == 1 {
                mem_copy(out, bufaddr(imp_hash), 32);
                vt_keep_slot(s, pp_xbytes(len), len);
                vt_len[s] = len;
                mem_copy(bufaddr(vt_dig) + s * 32, out, 32);
                if_bh_put(pp_nm[q], out);
                pp_rx_rename(dq, out);
                pp_hx(q, out);
                ok = 1;
            }
        }
    }
    pp_last_seal_us = wsub(imp_now_us(), t0);
    if ok == 0 {
        state_abort();
        vtx_ovl_drop(dq);
        pp_vt_forget(dq);
        return 0;
    }
    return ro;
}

// Done: the sealed block's figures become the last build's (pr_nsel,
// pr_gas, pr_ms and its parts, its stages; root_us the wait for its root,
// seal_us its real seal), for node_propose's line and the drivers.
// static bound 104 x86 instructions per call (tlc build0 insns, a34a3e97's compiler); target the same: it copies one block's figures, one 6-trip loop
@insns(104)
@budget(stage=done, us_tx=0.2, ratchet=0.65, field=PP.call_us-PP.sel_us-PP.exe_us-PP.dfr_us-PP.psl_us-PP.wait_us-PP.seal_us, per=P.t)
fn pp_done(sd: Sealed) -> u64 {
    let q = pp_slot(sd + 0);
    pr_nsel = pp_ns[q];
    pr_gas = pp_gs[q];
    pr_ms = pp_ms[q];
    pr_ms_sel = pp_mss[q];
    pr_ms_exec = pp_msx[q];
    let g = 0;
    while g < PR_G_N && g < 6 fuel 6 {
        pr_stg[g] = pp_stg[q * 6 + g];
        g = g + 1;
    }
    pr_stg[PR_G_ROOT] = pp_last_wait_us;
    pr_stg[PR_G_SEAL] = pp_last_seal_us;
    return 0;
}

// The open block's EIP-2935 slot of its parent: the provisional digest at
// prov it was written with becomes the real one at d32.
fn pp_fix(x: Executed, prov: u64, d32: u64) -> u64 {
    let q = pp_slot(x + 0);
    pp_xhist(pp_nm[q], prov, d32);
    return 0;
}

// 1 when pending block p is on parent and still kept (its candidate slot
// verified, its overlay), and this call's extra data fits the budget it
// was selected under (at most MAX_EXTRA, or no more than its call had).
@span(parent, 32) fn pp_fits(p: Posted, parent: u64) -> u64 {
    let q = pp_slot(p + 0);
    let d = bufaddr(pp_dg) + 32 * q;
    if mem_eq(bufaddr(pp_pd) + 32 * q, parent, 32) == 0 {
        return 0;
    }
    if vt_extra_n > MAX_EXTRA && vt_extra_n > pp_xn[q] {
        return 0;
    }
    let s = vt_find(d);
    if s >= VT_N || vt_st[s] != VtSt.Valid || vtx_ovl_has(d) != 1 {
        return 0;
    }
    return 1;
}

fn pp_drop_x(x: Executed) -> u64 {
    vt_rewind();
    return 0;
}

fn pp_drop_p(p: Posted) -> u64 {
    let q = pp_slot(p + 0);
    let d = bufaddr(pp_dg) + 32 * q;
    if pp_lc[q] == 0 {
        pp_st_drop(pp_nm[q]);
    }
    state_abort();
    vtx_ovl_drop(d);
    pp_vt_forget(d);
    pp_n_drop = wadd(pp_n_drop, 1);
    return 0;
}

// The receipts kept for provisional digest old32 (vt_rx_save) are block
// new32's.
@span(old32, 32, new32, 32) fn pp_rx_rename(old32: u64, new32: u64) -> u64 {
    let e = 0;
    while e < VT_RXN fuel VT_RXN {
        if vt_rx_ok[e] == 1 && mem_eq(bufaddr(vt_rx_dig) + 32 * e, old32, 32) == 1 {
            mem_copy(bufaddr(vt_rx_dig) + 32 * e, new32, 32);
        }
        e = e + 1;
    }
    return 0;
}

// The sealed block's transaction hashes (the pool's: mp_hash_of, each
// entry's at admission), kept with its digest d32 in one of two buffers
// (its number's parity) until pp_hx_arm hands them to the pool for its
// finalization.
@span(d32, 32) fn pp_hx(r: u64, d32: u64) -> u64 {
    let q = pp_r(r);
    let n = pp_ns[q];
    let b = pp_nm[q] % 2;
    pp_hxn[b] = 0;
    if n > PR_MAXTX || mp_h == 0 {
        return 0;
    }
    let k = 0;
    while k < n && k < PR_MAXTX fuel PR_MAXTX {
        let s = pp_sl[q * PR_MAXTX + k];
        if s >= MP_N {
            return 0;
        }
        mem_copy(bufaddr(pp_hxh) + 32 * (b * PR_MAXTX + k), mp_hash_of(s), 32);
        k = k + 1;
    }
    mem_copy(bufaddr(pp_hxd) + 32 * b, d32, 32);
    pp_hxnum[b] = pp_nm[q];
    pp_hxn[b] = wadd(n, 1);
    pp_n_hx = wadd(pp_n_hx, 1);
    return 0;
}

// The next block to finalize among the two kept (the lowest above the
// committed tip): its hashes in the pool's mp_hx (node/mempool.tl), as a
// verification keeps a peer block's, so its finalization takes its
// transactions out of the pool by them (mp_seen_kept) instead of decoding
// and hashing the block again. Finalizations lag a proposal, so the block
// sealed last is often not the next one.
fn pp_hx_arm() -> u64 {
    let b = 2;
    let i = 0;
    while i < 2 fuel 2 {
        if pp_hxn[i] != 0 && (vt_have_tip == 0 || pp_hxnum[i] > vt_tip_num) {
            if b == 2 || pp_hxnum[i] < pp_hxnum[b & 1] {
                b = i;
            }
        }
        i = i + 1;
    }
    if b > 1 {
        return 0;
    }
    let n = wsub(pp_hxn[b], 1);
    if n > PR_MAXTX || n > MP_HXN {
        return 0;
    }
    if mp_hx_ok == 1 && mem_eq(bufaddr(mp_hx_d), bufaddr(pp_hxd) + 32 * b, 32) == 1 {
        return 0;
    }
    mem_copy(bufaddr(mp_hx), bufaddr(pp_hxh) + 32 * b * PR_MAXTX, 32 * n);
    mp_hx_n = n;
    mem_copy(bufaddr(mp_hx_d), bufaddr(pp_hxd) + 32 * b, 32);
    mp_hx_ok = 1;
    return 0;
}

// The candidate slot holding provisional digest d32 freed.
@span(d32, 32) fn pp_vt_forget(d32: u64) -> u64 {
    let s = vt_find(d32);
    if s >= VT_N {
        return 0;
    }
    let o = vt_occ_of(s);
    if o != 0 {
        vt_drop(o);
    }
    if vt_used > 0 {
        vt_used = vt_used - 1;
    }
    return 0;
}

// The BLOCKHASH ring for a block executed on the pending block (number
// num, on the real parent d32): the real chain from the tip to d32, and
// nothing at num (a sibling's hash would answer for the provisional one).
@span(d32, 32) fn pp_bh_chain(d32: u64, num: u64) -> u64 {
    if vt_have_tip == 1 {
        if_bh_put(vt_tip_num, bufaddr(vt_tip));
    }
    let s = vt_find(d32);
    if s < VT_N && vt_st[s] == VtSt.Valid {
        let n = vt_path(s);
        if n <= VT_DEPTH {
            let i = 0;
            while i < n && i < VT_DEPTH fuel VT_DEPTH {
                let c = vt_link(i);
                if_bh_put(vt_num[c], bufaddr(vt_dig) + c * 32);
                i = i + 1;
            }
        }
    }
    if_bh_num[num % 256] = 0;
    return 0;
}

// The next block's header timestamp after one at ts (ms).
fn pp_next_ts(ts: Millis) -> Millis {
    if pp_tsstep > 0 {
        return wadd(ts, pp_tsstep);
    }
    let now = vt_now_ms();
    if now > ts {
        return now;
    }
    return wadd(ts, 1);
}

fn pp_init() -> u64 {
    if pp_ready == 1 {
        return 0;
    }
    pp_ready = 1;
    vt_init();
    pp_on = imp_env(bufaddr(pp_k_on), 8, 0);
    pp_tsstep = imp_env(bufaddr(pp_k_ts), 11, 0);
    return 0;
}

// The pending block dropped, if any (the pipeline idles).
fn pp_flush() -> u64 {
    let a = pp_unpark();
    if a != 0 {
        pp_drop_p(a);
    }
    return 0;
}

// The pipelined vt_node_propose: 1 with the digest of a block on parent at
// out (sealed with view's consensus context), else 0 with vt_propose_code.
@span(parent, 32, out, 32) fn pp_propose(parent: u64, view: View, ts_ms: Millis, out: u64) -> u64 {
    pp_init();
    pp_c_sel = 0;
    pp_c_exe = 0;
    pp_c_dfr = 0;
    pp_c_psl = 0;
    let t0 = imp_now_us();
    let r = pp_propose1(parent, view, ts_ms, out);
    // the next finalization's hashes, whichever path proposed
    pp_hx_arm();
    pp_c_call = wsub(imp_now_us(), t0);
    return r;
}

@span(parent, 32, out, 32) fn pp_propose1(parent: u64, view: View, ts_ms: Millis, out: u64) -> u64 {
    pp_why = 0;
    if pp_on == 0 || (vt_extra_n != 0 && pp_xok == 0) || vt_self_check != 0 {
        pp_why = PP_W_OFF;
        if pp_on == 1 && vt_extra_n != 0 && pp_xok == 0 {
            pp_why = PP_W_EXTRA;
        }
        pp_flush();
        pp_n_idle = wadd(pp_n_idle, 1);
        return pp_xpropose(parent, view, ts_ms, out);
    }
    let a = pp_unpark();
    if a != 0 {
        if pp_fits(a, parent) == 0 {
            pp_drop_p(a);
            return pp_fresh(parent, view, ts_ms, out);
        }
        pp_last_piped = 1;
        pp_n_piped = wadd(pp_n_piped, 1);
        return pp_step(a, parent, view, out);
    }
    return pp_fresh(parent, view, ts_ms, out);
}

// b: the block on parent built now (root deferred, provisionally sealed),
// then c..f.
@span(parent, 32, out, 32) fn pp_fresh(parent: u64, view: View, ts_ms: Millis, out: u64) -> u64 {
    pp_last_piped = 0;
    let x = pp_exec(0, parent, view, ts_ms, PP_REAL);
    if x == 0 {
        if pp_why == wadd(PP_W_BEGIN, PpErr.None) {
            pp_n_empty = wadd(pp_n_empty, 1);
        } else {
            pp_n_idle = wadd(pp_n_idle, 1);
        }
        return pp_xpropose(parent, view, ts_ms, out);
    }
    let p = pp_post(x, parent, view);
    if p == 0 {
        pp_why = PP_W_POST;
        pp_n_idle = wadd(pp_n_idle, 1);
        return pp_xpropose(parent, view, ts_ms, out);
    }
    pp_n_fresh = wadd(pp_n_fresh, 1);
    return pp_step(p, parent, view, out);
}

// c..f with block a pending (posted, provisionally sealed on parent).
@span(parent, 32, out, 32) fn pp_step(a: Posted, parent: u64, view: View, out: u64) -> u64 {
    let q = pp_slot(a + 0);
    let nq = 0;
    if q == 0 {
        nq = 1;
    }
    let dq = bufaddr(pp_dg) + 32 * q;
    let tsn = pp_next_ts(pp_tm[q]);
    // c: the next block executed on the pending one's provisional state
    pp_last_nt = 0;
    pp_last_full = 0;
    let t0 = imp_now_ms();
    pp_bh_chain(parent, pp_nm[q]);
    let b = pp_exec(nq, dq, view, tsn, PP_PROV);
    let reex = 0;
    if b == 0 && pp_bhre == 1 {
        reex = 1;
    }
    pp_last_pre_ms = wsub(imp_now_ms(), t0);
    // d: the pending block's root and its real seal
    let ro = pp_attach(a);
    if ro == 0 {
        if b != 0 {
            pp_drop_x(b);
        }
        vt_rewind();
        vt_propose_code = PP_E_STORE;
        return 0;
    }
    let sd = pp_seal(ro, view, out);
    if sd == 0 {
        if b != 0 {
            pp_drop_x(b);
        }
        vt_rewind();
        vt_propose_code = PrNoBlock.Invalid;
        return 0;
    }
    pp_done(sd);
    pr_ntx();
    // e: the next block posted and provisionally sealed on the real digest
    if b != 0 {
        pp_reparent(nq, out, bufaddr(pp_rt) + 32 * q);
        pp_fix(b, dq, out);
        let p = pp_post(b, out, view);
        if p != 0 {
            pp_last_nt = pp_ns[nq];
            pp_last_full = pp_fl[nq];
            pp_n_pre = wadd(pp_n_pre, 1);
            pp_park(p);
        }
    } else if reex == 1 {
        // it read the pending block's hash: executed again on the real one
        let b2 = pp_exec(nq, out, view, tsn, PP_REAL);
        if b2 != 0 {
            let p2 = pp_post(b2, out, view);
            if p2 != 0 {
                pp_last_nt = pp_ns[nq];
                pp_last_full = pp_fl[nq];
                pp_n_reexec = wadd(pp_n_reexec, 1);
                pp_park(p2);
            }
        }
    }
    // the sealed block's bytes for the caller (the next block's seal
    // replaced pr_buf), the state back at the tip as after a build
    pp_redone(out, q);
    vt_rewind();
    vt_propose_code = 0;
    vt_n_propose = wadd(vt_n_propose, 1);
    return 1;
}

// pr_buf, pr_p, pr_nsel and pr_gas: the block at out (slot q).
@span(out, 32) fn pp_redone(out: u64, q: u64) -> u64 {
    let r = pp_r(q);
    let s = vt_find(out);
    if s < VT_N {
        pp_xbuf(vt_raw[s], vt_len[s]);
    }
    pr_nsel = pp_ns[r];
    pr_gas = pp_gs[r];
    return 0;
}
