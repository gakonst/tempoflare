// xe_x3v.tl: TL_XE_VERIFY=1 (with TL_XE=3 in a STATE_FILES=xe build): a
// peer's block verified through xe's kernel, and xe's cache (xe_x3.tl)
// kept across it. Prefix x3v_.
//
// node/voter.tl vt_apply imports a block (decode, header and body checks,
// the senders as hints from the mempool and the recovery workers, then
// node/import.tl imp_execute with every root checked). Around its
// imp_execute:
//   xe_vfy_begin  the block's leading run of 0x76 transactions (at most
//                 PR_MAXTX) copied into records of their own (x3_srec,
//                 x3_sraw: a ref is the block position), each sender the
//                 hint's when the import has one; then what xe_x3.tl's
//                 x3_hot does for a selection in arrival order
//                 (TL_XE3_ARRIVAL=1): the records completed (x3_prep: the
//                 walk, the senders still missing in one batched recovery,
//                 the replay hashes and seen keys, indexes and columns), the
//                 cold cells filled, the ring and seen entries read
//                 (x3_ring_need: a live replay hash refuses its candidate),
//                 and the kernel run over the candidates in block order
//                 until the first one it does not run to a plain success
//                 (XE_SLOW, invalid, a revert taken back, a gas limit past
//                 the block's gas left): the hot segment is the block's
//                 leading h transactions, the import armed to write them.
//                 The block's facts are its header's (timestamp, base fee,
//                 gas limit, beneficiary), which imp_header_parent checked
//                 against the parent before. The senders x3_prep recovered
//                 become the import's hints.
//   the import    imp_execute1's plain verify branch (xok 2) asks
//                 xe_hot_put after exec_block_begin: the segment's writes,
//                 its receipts at 0 .. h - 1, gas and lanes, as on the
//                 leader; its own loop starts at position h (xe_hot_skip)
//                 and runs the rest generically, so a transaction the
//                 kernel refused is the generic path's, with its code; the
//                 gas used, receipts root, bloom and state root are then
//                 compared with the header's as for any block: a mismatch
//                 refuses the block with the generic path's code. When the
//                 import is not that branch (TL_PAR workers, staged
//                 receipts, per-transaction write-back) nothing is written
//                 and the import runs every transaction (the cache dropped).
//   xe_vfy_end    the block imported: the cache follows what the rest of
//                 the block wrote (x3_after1: the ring slots from the
//                 kernel's pointer to the node's, then each cached cell the
//                 block's journal shows written after the segment, x3_inv)
//                 and reflects the block (x3_tag its digest), so the next
//                 proposal on it, or the next peer block on it, keeps the
//                 warm cache instead of dropping it. Refused: the cache is
//                 left unkept (dropped at its next use) and an XV line says
//                 why ("XV <number> refused code=<import code> hot=<h>
//                 n=<transactions>").
// The cache is used only when it reflects the block's parent (x3_tag);
// otherwise it is dropped first (x3_drop) when the block has candidates, as
// a proposal on another parent drops it. A block with no candidate on a
// cache that reflects its parent still arms an empty segment, so the cache
// follows it. Not with TL_XE=4 (its sealer process builds only the
// leader's hot receipts), not while xe's own proposal runs (xe_pipe.tl
// xpp_busy: the blocks a proposal imports itself take the generic import),
// on forks other than T12 to T15, in a zone, or with TL_PAR workers.
// Counters on the XP line (xe_glue.tl) with TL_XE_VERIFY=1: xv_blk= (peer
// blocks whose leading segment ran on the kernel), xv_hot= and xv_gen=
// (their transactions on the kernel and on the generic path), xv_keep=
// (blocks the cache followed: x3_tag moved to a block the node imported),
// xv_drop= (drops for a verified block), xv_bad= (refused after a segment
// ran), xv_fall= (blocks the import's branch kept off the kernel),
// xv_us= (us in xe_vfy_begin and xe_vfy_end, all blocks).

@deterministic;

var x3v_k1: [u8; 16] = "TL_XE_VERIFY=";
var x3v_on: u64;                   // 0 unread, 1 off, 2 on (TL_XE_VERIFY=1 or 2)
var x3v_log: u64;                  // TL_XE_VERIFY=2: an XVB line a block (its phases' us)
var x3v_t: [u64; 8];               // this block's phase clocks (x3v_note)
var x3v_seq: u64;                  // records made: each one's XR_POS, so no older mark matches it
var x3v_nb: u64;                   // the block's transactions
var x3v_n_blk: u64;
var x3v_n_hot: u64;
var x3v_n_gen: u64;
var x3v_n_keep: u64;
var x3v_n_drop: u64;
var x3v_n_bad: u64;
var x3v_n_fall: u64;
var x3v_u: u64;
var x3v_w: [u8; 64] = "xv_blk xv_hot xv_gen xv_keep xv_drop xv_bad xv_fall xv_us ";

// 1 when TL_XE_VERIFY=1 (read once).
fn x3v_enabled() -> u64 {
    if x3v_on == 0 {
        x3v_on = 1;
        let v = xe_getenv(bufaddr(x3v_k1), 13);
        if v == 1 || v == 2 {
            x3v_on = 2;
        }
        if v == 2 {
            x3v_log = 1;
        }
    }
    if x3v_on == 2 {
        return 1;
    }
    return 0;
}

// Block transaction t (a pool slot of the decoded block) copied into
// position k's raw cell when it is a 0x76 transaction of at most XSV_RAWC
// bytes: its length, else 0.
fn x3v_put(k: u64, t: u64) -> u64 {
    let kind = pool_k(t);
    if kind == FieldKind.TxL {
        let m = pool_l(t);
        let q = pool_span(t, m);
        if rlp_hdr(q, wadd(q, m)) != 0 || rd_list == 1 || rd_off < q {
            return 0;                // a legacy list (or no header): not a 0x76 transaction
        }
        let hl = rd_off - q;
        if hl >= m {
            return 0;
        }
        let n1 = m - hl;
        return x3v_cp(k, mem_sl(q, m, hl, n1), n1);
    }
    if kind == FieldKind.Tx {
        let r = dec_tx_raw(t);
        if r >= POOL {
            return 0;
        }
        let n2 = pool_l(r);
        return x3v_cp(k, pool_span(r, n2), n2);
    }
    return 0;
}

// The n bytes at src into position k's raw cell when they are a 0x76
// transaction xe's walk takes: n, else 0.
@span(src, n) fn x3v_cp(k: u64, src: u64, n: u64) -> u64 {
    if n < 2 || n > XSV_RAWC || n > XFE_MAXRAW || k >= PR_MAXTX {
        return 0;
    }
    if load8(src) != 0x76 {
        return 0;
    }
    mem_copy(mem_sl(x3_vrawm(), X3_VWB, XSV_RAWC * k, n), src, n);
    return n;
}

// The block's leading 0x76 run (from pool slot t0, n transactions) into
// the verify records: each record zeroed, its raw length, a fresh XR_POS,
// and its sender when the import holds a hint for it. Their count.
fn x3v_load(t0: u64, n: u64) -> u64 {
    let hinted = 0;
    if n <= IMP_MAX_TX && imp_hint_n == n {
        hinted = 1;
    }
    let hb = imp_hint_m();
    let k = 0;
    while k < n && k < PR_MAXTX fuel PR_MAXTX {
        let len = x3v_put(k, wadd(t0, k));
        if len == 0 {
            break;
        }
        let x = x3_srec(k);
        hd_zero(x, XR_SZ);
        x3v_seq = wadd(x3v_seq, 1);
        store64(x + XR_POS, x3v_seq);
        xr_set_len(x, len, 0);
        xr_set_idx(x, XR_NOIDX, XR_NOIDX);
        let f = 0;
        if hinted == 1 {
            let hk = mem_sl(hb, IMP_HINT_BYTES, wmul(k, 21), 21);
            if load8(hk) == 0 {
                hd_copy(mem_sl(x, XR_SZ, XR_SENDER, 20), mem_sl(hk, 21, 1, 20), 20);
                f = XR_F_SENDER;
            }
        }
        xr_set_colf(x, XR_NOCOL, XR_NOCOL, f);
        k = k + 1;
    }
    return k;
}

// The hot segment's senders (its records') as the import's hints, so its
// sender loop recovers none of them again; with no hints yet, every other
// transaction marked as having none (n the block's transactions).
fn x3v_hints(n: u64, h: u64) -> u64 {
    if n > IMP_MAX_TX || h > n || h > PR_MAXTX {
        return 0;
    }
    let hb = imp_hint_m();
    if imp_hint_n != n {
        let k = 0;
        while k < n fuel IMP_MAX_TX {
            store8(mem_sl(hb, IMP_HINT_BYTES, wmul(k, 21), 21), 1);
            k = k + 1;
        }
        imp_hint_n = n;
    }
    let i = 0;
    while i < h fuel PR_MAXTX {
        let hk = mem_sl(hb, IMP_HINT_BYTES, wmul(i, 21), 21);
        if load8(hk) != 0 {
            store8(hk, 0);
            hd_copy(mem_sl(hk, 21, 1, 20), mem_sl(x3_rec(i), XR_SZ, XR_SENDER, 20), 20);
        }
        i = i + 1;
    }
    return 0;
}

// x3_drop for a verified block, counted as xv_drop (not the XP line's
// x3_drop, the proposals' own): 1, else 0.
fn x3v_drop() -> u64 {
    let d0 = x3_n_drop;
    let ok = x3_drop();
    x3v_n_drop = wadd(x3v_n_drop, wsub(x3_n_drop, d0));
    x3_n_drop = d0;
    return ok;
}

// The kernel over the block's first n positions (their records loaded),
// on the cache when ok (it reflects the block's parent), else on a dropped
// one; arrival order (x3_arr 1). The hot segment's length (x3_h), the
// import armed by xe_vfy_begin when the cache is kept (x3_live).
// Phase i's clock (TL_XE_VERIFY=2's XVB line): 1 records loaded, 2
// completed, 3 cells filled, 4 ring and seen read, 5 kernel and keys.
@pre(i < 8) fn x3v_note(i: u64) -> u64 {
    if x3v_log == 1 {
        x3v_t[i] = imp_now_us();
    }
    return 0;
}

fn x3v_hot(n: u64, hf: Hardfork, ok0: u64) -> u64 {
    let ok = ok0;
    let k = 0;
    let step = 0;
    while step < 129 && k < n fuel 129 {
        step = step + 1;
        let c = x3_prep(k, n, hf);
        if c == 0 {
            break;
        }
        k = wadd(k, c);
    }
    x3v_note(2);
    let m = 0;
    let i = 0;
    let stop0 = 0;
    while i < n && i < PR_MAXTX && stop0 == 0 fuel PR_MAXTX {
        if x3_rsn[i] == 0 {
            let xc = x3_rec(i);
            let tok = xr_token_col(xc);
            let ftk = xr_fee_col(xc);
            if tok >= XE_NTOK || ftk >= XE_NTOK {
                x3_rsn[i] = X3_W_IDX;
            } else if x3_toks(tok, ftk) == 0 {
                x3_rsn[i] = X3_W_FEE;
            } else {
                m = wadd(m, 1);
            }
        }
        if x3_rsn[i] != 0 {
            stop0 = 1;                // the leading run only
        }
        i = i + 1;
    }
    if ok == 0 && m == 0 {
        return 0;                    // nothing to run, no cache to follow: the generic import alone
    }
    x3_valid = 0;                    // the arenas change from here until the block imports
    if ok == 0 {
        ok = x3v_drop();
    } else if m > 0 && x3_node_ptr() != load64(xe_misc() + XM_PTR) {
        ok = x3v_drop();
    }
    if ok == 0 {
        return 0;
    }
    x3_live = 1;
    if m == 0 {
        return 0;                    // an empty segment: the cache follows the block
    }
    if xn_pf_on() == 1 {
        x3_pf_block(n);
    }
    let stop = 0;
    let nc = 0;
    let i1 = 0;
    while i1 < n && i1 < PR_MAXTX fuel PR_MAXTX {
        if x3_rsn[i1] == 0 && stop == 1 {
            x3_rsn[i1] = X3_W_AFTER;
        }
        if x3_rsn[i1] == 0 {
            let r = x3_rec(i1);
            let s = xr_sender_idx(r);
            let d = xr_recip_idx(r);
            let tk = xr_token_col(r);
            let fc = xr_fee_col(r);
            let w = 0;
            if s >= XI_MAX || d >= XI_MAX || tk >= XE_NTOK || fc >= XE_NTOK {
                w = X3_W_IDX;
            } else if x3_acc(s) == 0 || x3_acc(d) == 0 {
                w = X3_W_READ;
            } else if (x3_mark(r) & X3_MNOFT) != 0 && x3_utok(s) == 0 {
                w = X3_W_UTOK;
            } else if x3_bal(fc, s) == 0 || x3_bal(tk, s) == 0 || x3_bal(tk, d) == 0 {
                w = X3_W_READ;
            }
            x3_rsn[i1] = w;
            if w == 0 && nc < PR_MAXTX {
                x3_cand[nc] = i1;
                nc = wadd(nc, 1);
            }
        }
        if x3_rsn[i1] != 0 {
            stop = 1;
        }
        i1 = i1 + 1;
    }
    x3v_note(3);
    if nc > 0 {
        let tr0 = imp_now_us();
        let nk = x3_ring_need(nc);
        let tr1 = imp_now_us();
        if tr1 > tr0 {
            x3_u_rf = wadd(x3_u_rf, tr1 - tr0);
        }
        if nk == XE_U64 {
            x3_live = 0;             // a value did not read: no segment, the cache unkept
            return 0;
        }
        nc = nk;
    }
    x3_n_rfn = wadd(x3_n_rfn, x3_l_rfn);
    x3_m = nc;
    x3v_note(4);
    let mm = xe_mm();
    let wsb = xe_wsm();
    let gl = x3_gl;
    let shared = gl / 10;
    if hf_at(hf, Hardfork.T4) {
        shared = 0;
    }
    let left = wsub(gl, shared);
    x3_ptr0 = load64(xe_misc() + XM_PTR);
    let gas = 0;
    let h = 0;
    let j = 0;
    stop = 0;
    while j < nc && j < PR_MAXTX && h <= j && stop == 0 fuel PR_MAXTX {
        let pk = x3_cand[j];
        if pk >= PR_MAXTX {
            x3_live = 0;             // (never: a candidate is a block position) no segment, the cache unkept
            return 0;
        }
        let r2 = x3_rec(pk);
        if pk != j || load64(r2 + XR_GAS) > left {
            stop = 1;                // (pk: the candidates are the block's leading positions) the rest generic
        } else {
            let j1 = wadd(j, 8);
            if j1 < nc && j1 < PR_MAXTX && x3_cand[j1] < PR_MAXTX {
                xe_pf_tx(mm, x3_rec(x3_cand[j1]));
            }
            let j2 = wadd(j, 24);
            if j2 < nc && j2 < PR_MAXTX && x3_cand[j2] < PR_MAXTX {
                xe_pf_rec(x3_rec(x3_cand[j2]));
            }
            let p = load64(xe_misc() + XM_PTR);
            if p >= XE_RN {
                x3_live = 0;         // (never: the ring pointer is below XE_RN) no segment, the cache unkept
                return 0;
            }
            let pq = p + 8;
            if pq >= XE_RN {
                pq = pq - XE_RN;
            }
            if pq < XE_RN {
                xe_pf_ring(mm, pq);
            }
            let x = x3_tsp(h);
            hd_copy(x + X3_TOLD, xe_ring(p), 32);
            store64(x + X3_TEXP, load64(mem_sl(mm, XE_BYTES, XE_EXP + 8 * p, 8)));
            store64(x + X3_TPOS, p);
            let cl = x3_cell(h);
            xe_tx1(mm, r2, cl, wsb, 0);
            let cw = load64(cl);
            let st = XeStat(cw & 255);
            if st != XeStat.Ok {
                if st == XeStat.Revert {
                    x3_n_rev = wadd(x3_n_rev, 1);
                    if x3_undo(r2, cl, wsb, x) == 0 {
                        x3_live = 0;     // the arenas are not the node's: no segment, the cache unkept
                        return 0;
                    }
                }
                stop = 1;
            } else {
                let used = cw >> 8;
                left = wsub(left, used);
                gas = wadd(gas, used);
                let s2 = xr_sender_idx(r2);
                let d2 = xr_recip_idx(r2);
                let tk2 = xr_token_col(r2);
                let fc2 = xr_fee_col(r2);
                if s2 < XI_MAX && d2 < XI_MAX && tk2 < XE_NTOK && fc2 < XE_NTOK {
                    x3_dirty(fc2, s2);
                    x3_dirty(tk2, d2);
                    if tk2 != fc2 {
                        x3_dirty(tk2, s2);
                    }
                    x3_fu[fc2] = 1;
                }
                h = wadd(h, 1);
            }
        }
        j = j + 1;
    }
    x3_h = h;
    x3_gas = gas;
    x3_ptr1 = load64(xe_misc() + XM_PTR);
    x3_keys(h);
    return h;
}

// node/voter.tl vt_apply, before the block's imp_execute (its header at
// pool slot hdr, decoded into slot 0): with TL_XE=3 and TL_XE_VERIFY=1,
// the block's leading hot run on the kernel and the import armed to write
// it. The segment's length (0: the import runs every transaction).
fn xe_vfy_begin(hdr: u64) -> u64 {
    x3_vm = 0;
    x3_arm = 0;
    xe_init();
    if xe_mode != 3 || xpp_busy == 1 || x3v_enabled() == 0 {
        return 0;
    }
    if xe_x4 == 1 {
        x3v_n_fall = wadd(x3v_n_fall, 1);   // TL_XE=4's sealer takes the leader's receipts only (xe_x4.tl): TL_XE=3 alone
        return 0;
    }
    x3_init();
    if x3_live == 1 {
        return 0;                    // (never: a proposal's cache between its x3_hot and x3_sealed)
    }
    let t0 = imp_now_us();
    let h = x3v_begin(hdr);
    x3v_u = wadd(x3v_u, wsub(imp_now_us(), t0));
    return h;
}

fn x3v_begin(hdr: u64) -> u64 {
    x3_h = 0;
    x3_m = 0;
    x3_cut = 0;
    x3_gas = 0;
    x3_jset = 0;
    x3_l_rfn = 0;
    x3_l_fill = 0;
    let txs = fld(0, B_TXS);
    let n = pool_l(txs);
    let t0 = pool_v(txs);
    x3v_nb = n;
    if n > IMP_MAX_TX {
        return 0;
    }
    // the import's plain verify branch only (node/import.tl imp_execute1's
    // xok 2): no TL_PAR workers, staged receipts or per-transaction
    // write-back
    if imp_px_w != 0 || imp_pa_on != 0 || imp_rq == 1 || imp_wb_tx == 1 || imp_build != 0 {
        x3v_n_fall = wadd(x3v_n_fall, 1);
        return 0;
    }
    let ts = imp_u(hdr, I_TIMESTAMP);
    let hf = imp_hf_at(ts);
    let fk = na_tempo(hf);
    if fork_before(fk, Fork.T12) || fork_after(fk, Fork.T15) || gas_zone != 0 || hf_num(hf) >= 4294967296 {
        x3v_n_fall = wadd(x3v_n_fall, 1);
        return 0;
    }
    let inner = imp_inner(hdr);
    let pf = fld(inner, I_PARENT);
    let ok = 0;
    if x3_valid == 1 && pool_l(pf) == 32 && mem_eq(bufaddr(x3_tag), pool_span(pf, 32), 32) == 1 {
        ok = 1;
    }
    if fork_isnt(fk, x3_fk) {
        ok = 0;                      // the facts depend on the fork
        x3_valid = 0;
        x3_fk = fk;
    }
    gas_set_fork(FORK_OSAKA, fk);
    xe_fe_cfg(imp_chain, gp(GP_TX), gp(GP_TX_DATA_ZERO), gp(GP_TX_FLOOR_PER_TOKEN), HD_EXP_GAS);
    let cn = x3_s(X3_SCN);
    hd_zero(cn, 32);
    let bfl = fld(inner, I_BENEFICIARY);
    if pool_l(bfl) == 20 {
        mem_copy(mem_sl(cn, 32, 12, 20), pool_span(bfl, 20), 20);
    }
    x3_blk_at(ts, imp_u(hdr, I_BASE_FEE), imp_u(hdr, I_GAS_LIMIT));
    x3_ser = wadd(x3_ser, 1);
    x3_dn = 0;
    let t = 0;
    while t < 4 fuel 4 {
        x3_fu[t] = 0;
        t = t + 1;
    }
    x3_vm = 1;
    let w = 0;
    while w < 8 fuel 8 {
        x3v_t[w] = 0;
        w = w + 1;
    }
    x3v_note(0);
    let nv = x3v_load(t0, n);
    x3v_note(1);
    let arr0 = x3_arr;
    x3_arr = 1;
    let h = x3v_hot(nv, hf, ok);
    x3_arr = arr0;
    x3v_note(5);
    if x3_live == 1 {
        x3_arm = 1;                  // the import's xe_hot_put writes the segment (h may be 0)
        if h > 0 {
            x3v_hints(n, h);
        }
    } else {
        x3_h = 0;
    }
    return x3_h;
}

// node/voter.tl vt_apply, after the block's imp_execute (its code e, 0
// when every check and root matched): the cache follows the block and
// reflects it, else it is left unkept.
fn xe_vfy_end(e: u64) -> u64 {
    if x3_vm == 0 {
        return 0;
    }
    let t0 = imp_now_us();
    x3_arm = 0;
    let h = x3_vskip;                // the segment the import wrote (0: none)
    if h > 0 {
        x3v_n_blk = wadd(x3v_n_blk, 1);
        x3v_n_hot = wadd(x3v_n_hot, h);
        x3v_n_gen = wadd(x3v_n_gen, wsub(x3v_nb, h));
    }
    if e == 0 && x3_live == 1 && x3_jset == 1 {
        x3_after1(1);
        if x3_live == 1 {
            mem_copy(bufaddr(x3_tag), bufaddr(imp_hash), 32);
            x3_valid = 1;
            x3v_n_keep = wadd(x3v_n_keep, 1);
        }
    } else if e != 0 && h > 0 {
        x3v_n_bad = wadd(x3v_n_bad, 1);
        put('X');
        put('V');
        put(' ');
        put_num(wsub(imp_kept_num, 1));
        x3v_kvs(bufaddr(x3v_r1), 16, e);
        x3v_kvs(bufaddr(x3v_r2), 16, h);
        x3v_kvs(bufaddr(x3v_r3), 16, x3v_nb);
        put(10);
    }
    x3_live = 0;
    x3_vm = 0;
    x3_vskip = 0;
    let t1 = imp_now_us();
    x3v_u = wadd(x3v_u, wsub(t1, t0));
    if x3v_log == 1 {
        x3v_xvb(h, wsub(t1, t0));
    }
    return 0;
}

var x3v_b1: [u8; 64] = "txs hot ld_us prep_us fill_us ring_us k_us end_us x3_fill ";

// TL_XE_VERIFY=2: "XVB <number> txs= hot= ld_us= prep_us= fill_us= ring_us=
// k_us= end_us= x3_fill=" for the block just imported: its transactions,
// its hot segment, xe_vfy_begin's phases (records loaded, completed, cells
// filled, ring and seen read, kernel and keys; 0 for a phase it did not
// reach), xe_vfy_end's us (the cache's catch-up) and the cells filled
// from the node state.
fn x3v_xvb(h: u64, eus: u64) -> u64 {
    put('X');
    put('V');
    put('B');
    put(' ');
    put_num(wsub(imp_kept_num, 1));
    x3v_bkv(0, x3v_nb);
    x3v_bkv(1, h);
    let i = 1;
    while i < 6 fuel 6 {
        let d = 0;
        if x3v_t[i] != 0 && x3v_t[i - 1] != 0 {
            d = wsub(x3v_t[i], x3v_t[i - 1]);
        }
        x3v_bkv(i + 1, d);
        i = i + 1;
    }
    x3v_bkv(7, eus);
    x3v_bkv(8, x3_l_fill);
    put(10);
    return 0;
}

@pre(k < 16) fn x3v_bkv(k: u64, v: u64) -> u64 {
    put(' ');
    let i = 0;
    let w = 0;
    while i < 64 && w <= k fuel 64 {
        let c = x3v_b1[i];
        if c == ' ' {
            w = wadd(w, 1);
        } else if w == k {
            put(c);
        }
        i = i + 1;
    }
    put('=');
    put_num(v);
    return 0;
}

var x3v_r1: [u8; 16] = "refused code";
var x3v_r2: [u8; 16] = "hot";
var x3v_r3: [u8; 16] = "n";

// " <key>=<v>", the key the first bytes of k up to a zero (at most kn).
@span(k, kn) fn x3v_kvs(k: u64, kn: u64, v: u64) -> u64 {
    put(' ');
    let i = 0;
    while i < kn fuel 64 {
        let c = load8(k + i);
        if c == 0 {
            break;
        }
        put(c);
        i = i + 1;
    }
    put('=');
    put_num(v);
    return 0;
}

// " <the k-th name of x3v_w>=<v>".
fn x3v_kv(k: u64, v: u64) -> u64 {
    put(' ');
    let i = 0;
    let w = 0;
    while i < 64 && w <= k fuel 64 {
        let c = x3v_w[i];
        if c == ' ' {
            w = wadd(w, 1);
        } else if w == k {
            put(c);
        }
        i = i + 1;
    }
    put('=');
    put_num(v);
    return 0;
}

// The XP line's verify counters (xe_glue.tl), with TL_XE_VERIFY=1 only.
fn x3v_summary() -> u64 {
    if x3v_on != 2 {
        return 0;
    }
    x3v_kv(0, x3v_n_blk);
    x3v_kv(1, x3v_n_hot);
    x3v_kv(2, x3v_n_gen);
    x3v_kv(3, x3v_n_keep);
    x3v_kv(4, x3v_n_drop);
    x3v_kv(5, x3v_n_bad);
    x3v_kv(6, x3v_n_fall);
    x3v_kv(7, x3v_u);
    return 0;
}
