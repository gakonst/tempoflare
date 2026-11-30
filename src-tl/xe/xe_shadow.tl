// xe_shadow.tl: TL_XE=2, the development check of src-tl/xe/xe_nb.tl. Per
// admitted transaction, xe gathers and runs it alone (a run of one) and
// keeps its outputs and final values in its arenas without writing
// anything; the generic exec_tx then runs it, and xe_sh_post compares: the
// result, status, gas used, the log list's bytes (transferWithMemo's three
// logs, transfer's two) and the bloom, then (with
// exec's batch flushed into the node state) every slot xe would have
// written against the node state. The first difference prints
//   xe shadow: tx <k> check <c> ...
// and exits 70, so a gas, log or ordering mistake shows at its transaction,
// not at a state root blocks later. Shadow runs are slow (a flush and a
// gather per transaction): a check, never a measurement.

@deterministic;

var xe_sh_k: u64;      // the transaction planned + 1, 0 none
var xe_sh_ok: u64;     // transactions compared equal
var xe_sh_b: u64;      // the planned receipt tail (XE_RT2 bytes)
var xe_sh_n: u64;      // its length (XE_RT, or XE_RT2 for transferWithMemo)

@span(return, XE_RT2) fn xe_shb() -> u64 {
    if xe_sh_b == 0 {
        xe_sh_b = nd_alloc(XE_RT2);
    }
    if xe_sh_b == 0 { exit(99); }
    return xe_sh_b;
}

// exec_tx's log list (if_logs, if_logs_len bytes).
@trusted("if_logs and if_logs_len are set together by exec_tx (node/handler.tl hd_logs_build: the list in its hd_out buffer, mapped for the block); halts unless n is if_logs_len and if_logs is set") @span(return, n) fn xe_sh_logs(n: u64) -> u64 {
    if n != if_logs_len || if_logs == 0 { exit(70); }
    return if_logs;
}

// exec_tx's receipt tail (if_rtail): its bloom string and list header.
@trusted("if_rtail is node/handler.tl hd_out, whose list if_logs is at if_rtail + 267 (hd_logs_build sets them together); halts unless that holds") @span(return, 267) fn xe_sh_rtail() -> u64 {
    if if_rtail == 0 || if_logs != wadd(if_rtail, 267) { exit(70); }
    return if_rtail;
}

fn xe_sh_fail(k: u64, c: u64, got: u64, want: u64) -> ! {
    put('x'); put('e'); put(' '); put('s'); put('h'); put('a'); put('d'); put('o'); put('w'); put(':');
    put(' '); put('t'); put('x'); put(' '); put_num(k);
    put(' '); put('c'); put('h'); put('e'); put('c'); put('k'); put(' '); put_num(c);
    put(' '); put('g'); put('o'); put('t'); put(' '); put_num(got);
    put(' '); put('w'); put('a'); put('n'); put('t'); put(' '); put_num(want);
    put('\n');
    flush();
    exit(70);
    return 0;
}

// node/import.tl imp_px_meta(t, 1) of block transaction t: its payment and
// sub-block bits.
fn xe_sh_meta(t: u64) -> u64 {
    return imp_px_meta(t, 1);
}

// Before exec_tx: the plan for block transaction k, or none.
fn xe_sh_pre(k: u64) -> u64 {
    xe_sh_k = 0;
    if xe_admit(k, wadd(xe_t0, k)) == 0 {
        xe_pass1(xe_awhy);
        return XE_PASS;
    }
    // what node/import.tl takes for a transaction of xe's run (xe_owns)
    let mt = xe_sh_meta(wadd(xe_t0, k));
    if mt != 20 {
        xe_sh_fail(k, 13, mt, 20);
    }
    if tp_bat_flush() != IfRes.Ok {
        xe_pass1(1);
        return XE_PASS;
    }
    if xe_go(k, 1) != 1 {
        if xe_nm > 0 {
            xe_pass1(xe_kwhy(xe_kst, xe_ksub));
        } else {
            xe_pass1(xe_gwhy);
        }
        return XE_PASS;
    }
    xe_take(0);
    if load64(xe_ts(0) + XNB_KIND) == XR_K_MEMO {
        hd_copy(xe_shb(), xe_rt2m(), XE_RT2);
        xe_sh_n = XE_RT2;
    } else {
        hd_copy(xe_shb(), xe_rtm(), XE_RT);
        xe_sh_n = XE_RT;
    }
    xe_sh_k = k + 1;
    return XE_PASS;
}

// Slot k32 of a20 in the node state equals the 32 bytes at want.
@span(a20, 20, k32, 32, want, 32) fn xe_sh_eq(a20: u64, k32: u64, want: u64) -> u64 {
    let v = mem_sl(xe_sbm(), XE_SB, XB_V2, 32);
    if xn_rd(a20, k32, 0, v) == 0 {
        return 0;
    }
    return hd_eqs(v, want, 32);
}

// After exec_tx ran block transaction k with result s: the comparison.
fn xe_sh_post(k: u64, s: u64) -> u64 {
    if xe_sh_k != k + 1 {
        return 0;
    }
    xe_sh_k = 0;
    let r = xe_rec(0);
    let gas = load64(xe_resc(0)) >> 8;
    if s != IfRes.Ok || if_success != 1 {
        xe_sh_fail(k, 1, s, IfRes.Ok);
    }
    if if_gas_used != gas {
        xe_sh_fail(k, 2, if_gas_used, gas);
    }
    let b = xe_shb();
    if xe_sh_n == XE_RT2 {
        if if_logs_len != XE_RT2 - 267 {
            xe_sh_fail(k, 3, if_logs_len, XE_RT2 - 267);
        }
        if mem_eq(xe_sh_logs(XE_RT2 - 267), b + 267, XE_RT2 - 267) == 0 {
            xe_sh_fail(k, 4, 0, 0);
        }
    } else {
        if if_logs_len != XE_RT - 267 {
            xe_sh_fail(k, 3, if_logs_len, XE_RT - 267);
        }
        if mem_eq(xe_sh_logs(XE_RT - 267), b + 267, XE_RT - 267) == 0 {
            xe_sh_fail(k, 4, 0, 0);
        }
    }
    if hd_eqs(xe_sh_rtail() + 11, b + 11, 256) == 0 {
        xe_sh_fail(k, 5, 0, 0);
    }
    if tp_bat_flush() != IfRes.Ok {
        xe_sh_fail(k, 6, 0, 0);
    }
    let w = mem_sl(xe_sbm(), XE_SB, XB_V, 32);
    let g = xe_gm();
    let gn = xe_gn;
    if gn > XE_GMAX {
        gn = XE_GMAX;
    }
    let q = 0;
    while q < gn fuel XE_GMAX {
        let e = mem_sl(g, XE_GB, 32 * q, 32);
        let t = load64(e) & 255;
        let i = load64(e) >> 8;
        if t < XE_NTOK && i < XI_MAX {
            let c = xe_cell(t, i);
            xe_put128(w, load64(c), load64(c + 8));
            if xe_sh_eq(xi_trec(t) + 12, xi_rec(i) + XA_BKEY, w) == 0 {
                xe_sh_fail(k, 7, t, i);
            }
        }
        q = q + 1;
    }
    let t = 0;
    while t < XE_NTOK fuel XE_NTOK {
        let tr = xi_trec(t);
        if load64(tr + XT_FRUN) == xe_run {
            let cl = mem_sl(xe_misc(), 512, XM_COLL + 16 * t, 16);
            xe_put128(w, load64(cl), load64(cl + 8));
            if xe_sh_eq(xi_fixa(XFA_FM) + 12, tr + XT_COLL, w) == 0 {
                xe_sh_fail(k, 8, t, 0);
            }
        }
        t = t + 1;
    }
    let x = xe_ts(0);
    let nm = xe_fixa_nm();
    hd_u64_32(w, load64(x + XNB_VB));
    if xe_sh_eq(nm, x + XNB_SEEN, w) == 0 {
        xe_sh_fail(k, 9, 0, 0);
    }
    if xe_sh_eq(nm, x + XNB_RING, r + XR_REPLAY) == 0 {
        xe_sh_fail(k, 10, 0, 0);
    }
    if load64(x + XNB_FL) == 1 && xe_sh_eq(nm, x + XNB_OSEEN, mem_sl(xe_sbm(), XE_SB, XB_Z, 32)) == 0 {
        xe_sh_fail(k, 11, 0, 0);
    }
    let p = xe_ptr0 + 1;
    if p >= XE_RN {
        p = 0;
    }
    hd_u64_32(w, p);
    let kp = mem_sl(xe_sbm(), XE_SB, XB_K, 32);
    hd_u64_32(kp, HD_RING_PTR);
    if xe_sh_eq(nm, kp, w) == 0 {
        xe_sh_fail(k, 12, p, 0);
    }
    xe_sh_ok = wadd(xe_sh_ok, 1);
    return 0;
}

fn xe_sh_summary() -> u64 {
    if xe_mode == 2 {
        put(' '); put('x'); put('e'); put('_'); put('s'); put('h'); put('_'); put('o'); put('k'); put('='); put_num(xe_sh_ok);
    }
    return 0;
}
