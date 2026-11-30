// The bounded classification paths of node/enc_bnd.tl against the general
// ones they replace on the recovery worker (tests/node/enc_bnd): each
// transaction (a line of EIP-2718 hex on stdin) goes in a recovery job as
// rcw_one takes it (its sender with the job), is decoded as rcw_one decodes
// it, and is classified under every fork twice: by rcw_cls (node/propose.tl,
// over eb_canon, eb_nonce, eb_fee and eb_paym) and by rcw_cls_orig below,
// main's rcw_cls before the bounded paths, over the general encoder and
// copies of main's pr_cls_nonce, pr_fee_class and imp_is_payment (and their
// helpers); the job's classification bytes (128 .. RCW_HDR) must be the
// same. The general paths the change rewrote (pr_cls_nonce, pr_fee_class,
// imp_is_payment, hd_calls_of) are compared with main's too (neb_gen), and
// eb_canon with the general encoder's check on its own, over a buffer that
// holds a transaction longer than a job's.
// usage: node_enc_bnd [fault [mode]] < hex lines; fault sets eb_fault (the
// canary); mode 1 runs only the reference, 2 only rcw_cls (debugging
// aids), 3 measures instead (neb_measure). Prints a summary line; exits 1
// on any difference.

const NEB_FORKS = 22;              // forks 0 .. 21 (Hardfork.T15 is 19)
const NEB_BIG = 65536;             // the longest transaction read
var neb_big: u64;                  // NEB_BIG bytes: a transaction past a job's
var neb_a: [u8; 512];              // the reference's classification bytes
var neb_n: [u64; 32];              // counters
var neb_arg: [u8; 32];
var neb_mode: u64;
var neb_pa: [u8; 128];             // perf_event_attr (neb_measure)
var neb_g: [u8; 160];              // neb_gen's copies of the reference's words
var neb_hw: [u8; 8];               // a fork ordinal, read back as a Hardfork (hf_load)

// The summary's names, 8 characters each.
var neb_nm: [u8; 152] = "tx      decoded canon   big     runs    classed n_none  n_acct  n_2d    n_exp   f_none  f_fixed f_infer f_fall  f_dex   payment general dif     ";

@span(return, NEB_BIG) fn neb_bigm() -> u64 { if neb_big == 0 { exit(95); } return neb_big; }

@total fn neb_hexv(c: u64) -> u64 {
    if c >= 48 && c <= 57 { return c - 48; }
    if c >= 97 && c <= 102 { return c - 87; }
    if c >= 65 && c <= 70 { return c - 55; }
    return 255;
}

// Name k of neb_nm, =, v and a space.
@pre(k < 19) fn neb_put(k: u64, v: u64) -> u64 {
    let i = 0;
    while i < 8 fuel 8 {
        let c = neb_nm[8 * k + i];
        if c != 32 { put(c); }
        i = i + 1;
    }
    put(61);
    put_num(v);
    put(32);
    return 0;
}

// Decodes the len bytes at p as rcw_one does: the tx slot, POOL when not one.
@grant(decode) fn neb_decode(p: u64, len: u64) -> u64 {
    mp_raw[0] = p;
    mp_cap[0] = len;
    mp_len[0] = len;
    pr_p = 0;
    pr_item(0);                     // alone, as a block's list item
    let t = vt_decode_tx(pr_buf, pr_p);
    if t == 0 {
        return POOL;
    }
    return t;
}

@span(j, RCW_SZ) fn neb_clear(j: u64) -> u64 {
    let k = 128;
    while k < RCW_HDR fuel RCW_HDR {
        store8(j + k, 0);
        k = k + 1;
    }
    return 0;
}

@grant(decode) fn main() -> u64 {
    tempo_schemas();
    if_txquiet = 1;
    exec_init();
    pr_init();
    hd_init();
    mp_enable();
    rcw_base = nd_mmap_shared(RCW_RING);
    nd_pool_note(rcw_base, RCW_RING, ND_P_RCW_BASE);
    if argc() > 1 {
        neb_argv(1);
        eb_fault = wsub(neb_arg[0], 48);
        if argc() > 2 {
            neb_argv(2);
            neb_mode = wsub(neb_arg[0], 48);
        }
    }
    neb_big = nd_alloc(NEB_BIG);
    read_all();
    let line = 0;
    let bad = 0;
    let ls = 0;                     // the line's first byte
    let k = 0;
    while k < len fuel MAX_SRC {
        if at(k) == 10 {
            if wsub(k, ls) >= 2 {
                line = wadd(line, 1);
                if bad == 0 {
                    bad = neb_line(ls, k, line);
                }
            }
            ls = k + 1;
        }
        k = k + 1;
    }
    if len > ls && len - ls >= 2 && bad == 0 {
        line = wadd(line, 1);
        bad = neb_line(ls, len, line);
    }
    neb_put(0, line);
    neb_put(1, neb_n[0]);       // decoded
    neb_put(2, neb_n[1]);       // eb_canon 1
    neb_put(3, neb_n[2]);       // past RCW_PAY
    neb_put(4, neb_n[3]);       // a transaction under a fork
    neb_put(5, neb_n[4]);       // classified
    neb_put(6, neb_n[10]);      // their nonce checks
    neb_put(7, neb_n[11]);
    neb_put(8, neb_n[12]);
    neb_put(9, neb_n[13]);
    neb_put(10, neb_n[20]);     // their fee checks
    neb_put(11, neb_n[21]);
    neb_put(12, neb_n[22]);
    neb_put(13, neb_n[23]);
    neb_put(14, neb_n[24]);
    neb_put(15, neb_n[6]);      // is_payment 1
    neb_put(16, neb_n[7]);      // neb_gen's runs
    neb_put(17, bad);
    put(10);
    flush();
    if bad != 0 {
        return 1;
    }
    return 0;
}

// The hex digits at src[ls, e) as a transaction (in the job when it fits,
// else in neb_big): neb_one's answer, 0 for a line that is not hex.
@grant(decode) fn neb_line(ls: u64, e: u64, line: u64) -> u64 {
    let n = wsub(e, ls) >> 1;
    let j = rcw_job(0);
    if n <= RCW_PAY {
        let d = mem_sl(j, RCW_SZ, RCW_HDR, n);
        if neb_fill(d, n, ls) == 0 {
            return 0;
        }
        return neb_one(j, d, n, line);
    }
    if n > NEB_BIG {
        return 0;
    }
    let b = mem_sl(neb_bigm(), NEB_BIG, 0, n);
    if neb_fill(b, n, ls) == 0 {
        return 0;
    }
    return neb_one(j, b, n, line);
}

// The n bytes of the hex digits at src[ls..] into d: 1, 0 when not hex.
@span(d, n) fn neb_fill(d: u64, n: u64, ls: u64) -> u64 {
    let ok = 1;
    let k = 0;
    while k < n fuel NEB_BIG {
        let q = wadd(ls, wmul(2, k));
        let hi = neb_hexv(at(q));
        let lo = neb_hexv(at(wadd(q, 1)));
        if hi > 15 || lo > 15 {
            ok = 0;
        }
        store8(d + k, (hi & 15) * 16 + (lo & 15));
        k = k + 1;
    }
    return ok;
}

@trusted("argv builtin: argument i, at most 31 bytes, into the 32-byte neb_arg") fn neb_argv(i: u64) -> u64 { return argv(i, neb_arg, 0, 31); }
@trusted("perf_event_open(2) with neb_pa, a 128-byte perf_event_attr: the fd or an error") fn neb_perf_open() -> u64 { return syscall6(298, bufaddr(neb_pa), 0, 18446744073709551615, 18446744073709551615, 8, 0); }

// One transaction of n bytes at p (the job's bytes when it fits): 1 when
// the bounded paths differ (printed), else 0.
@grant(decode) @span(j, RCW_SZ, p, n) fn neb_one(j: u64, p: u64, n: u64, line: u64) -> u64 {
    // its sender (32, 20 bytes) and hash (96, 32): from the line number
    let k = 0;
    while k < 32 fuel 32 {
        if k < 20 {
            store8(j + 32 + k, wadd(wmul(line, 131), k * 29 + 7) & 255);
        }
        store8(j + 96 + k, wadd(wmul(line, 61), k * 37 + 3) & 255);
        k = k + 1;
    }
    store64(j + 16, n);
    store8(j + 56, 0);
    store8(j + 57, 0);
    store8(j + 58, 1);
    let t = neb_decode(p, n);
    if t >= POOL {
        return 0;
    }
    neb_n[0] = wadd(neb_n[0], 1);
    // eb_canon on its own: the general check's answer (0 past RCW_PAY)
    let c0 = 0;
    enc_init();
    enc_tx_2718(t);
    if wp == n && n <= RCW_PAY {
        if mem_eq(enc_at(0, n), p, n) == 1 { c0 = 1; }
    }
    let c1 = eb_canon(t, p, n);
    if n > RCW_PAY {
        neb_n[2] = wadd(neb_n[2], 1);
    }
    neb_n[1] = wadd(neb_n[1], c1);
    if c0 != c1 {
        put(100); put(99); put(32); put_num(line); put(32); put_num(c0); put(32); put_num(c1); put(10); flush();
        return 1;
    }
    if n > RCW_PAY {
        return 0;
    }
    if neb_mode == 3 {
        return neb_measure(j, p, n, line);
    }
    let hf = 0;
    while hf < NEB_FORKS fuel NEB_FORKS {
        store64(rcw_ctl(), hf + 1);
        neb_clear(j);
        t = neb_decode(p, n);
        if neb_mode != 2 { rcw_cls_orig(t, j, n); }
        let q = 0;
        while q < 320 fuel 320 { neb_a[q] = load8(j + 128 + q); q = q + 1; }
        if load64(j + 128) != 0 {
            let nc = load64(j + 168);
            if nc < 4 { neb_n[10 + nc] = wadd(neb_n[10 + nc], 1); }
            let fk = load64(j + 176);
            if fk < 5 { neb_n[20 + fk] = wadd(neb_n[20 + fk], 1); }
            neb_n[6] = wadd(neb_n[6], load64(j + 152));
        }
        neb_clear(j);
        t = neb_decode(p, n);
        if neb_mode != 1 { rcw_cls(t, j, n); }
        neb_n[3] = wadd(neb_n[3], 1);
        if load64(j + 128) != 0 { neb_n[4] = wadd(neb_n[4], 1); }
        q = 0;
        while q < 320 fuel 320 {
            if neb_a[q] != load8(j + 128 + q) {
                put(100); put(106); put(32); put_num(line); put(32); put_num(hf); put(32); put_num(128 + q); put(10); flush();
                return 1;
            }
            q = q + 1;
        }
        store64(bufaddr(neb_hw), hf);
        if neb_mode == 0 && neb_gen(t, hf_load(bufaddr(neb_hw)), j, line) == 1 {
            return 1;
        }
        hf = hf + 1;
    }
    return 0;
}

// The validator's general paths this change rewrote (pr_cls_nonce,
// pr_fee_class with a fee payer signature too, imp_is_payment,
// hd_calls_of) against main's, on decoded tx t under fork hf (j: the job,
// its sender and hash): 1 when they differ (printed), else 0.
@grant(decode) @span(j, RCW_SZ) fn neb_gen(t: u64, hf: Hardfork, j: u64, line: u64) -> u64 {
    let what = 0;
    pr_cls_nonce_orig(t, 0, hf, j + 32, j + 96);
    let a0 = pr_va[0]; let a1 = pr_vb[0]; let a2 = pr_non[0]; let a3 = pr_nchk[0];
    neb_cp32(0, pr_xh_at(0)); neb_cp32(32, pr_nkey_at(0));
    pr_cls_nonce(t, 0, hf, j + 32, j + 96);
    if a0 != pr_va[0] || a1 != pr_vb[0] || a2 != pr_non[0] || a3 != pr_nchk[0] || neb_eq32(0, pr_xh_at(0)) == 0 || neb_eq32(32, pr_nkey_at(0)) == 0 {
        what = 1;
    }
    w_copy(pr_from, j + 32);
    let r0 = pr_fee_class_orig(t, 0, hf);
    let f0 = pr_fk[0];
    neb_cp32(64, pr_ftok_at(0)); neb_cp32(96, pr_maxw_at(0)); neb_cp32(128, pr_payer_at(0));
    let r1 = pr_fee_class(t, 0, hf);
    if r0 != r1 || f0 != pr_fk[0] || neb_eq32(64, pr_ftok_at(0)) == 0 || neb_eq32(96, pr_maxw_at(0)) == 0 || neb_eq32(128, pr_payer_at(0)) == 0 {
        what = 2;
    }
    if imp_is_payment_orig(t, hf) != imp_is_payment(t, hf) {
        what = 3;
    }
    hd_calls_of_orig(t);
    let n0 = hd_ncalls;
    let c0 = hd_cto[0]; let d0 = hd_cdata[0]; let l0 = hd_clen[0];
    hd_calls_of(t);
    if n0 != hd_ncalls || c0 != hd_cto[0] || d0 != hd_cdata[0] || l0 != hd_clen[0] {
        what = 4;
    }
    if what != 0 {
        put(100); put(103); put(32); put_num(line); put(32); put_num(hf_num(hf)); put(32); put_num(what); put(10); flush();
        return 1;
    }
    neb_n[7] = wadd(neb_n[7], 1);
    return 0;
}

@span(a, 32) @pre(o <= 128) fn neb_cp32(o: u64, a: u64) -> u64 {
    let k = 0;
    while k < 32 fuel 32 { neb_g[o + k] = load8(a + k); k = k + 1; }
    return 0;
}

@span(a, 32) @pre(o <= 128) fn neb_eq32(o: u64, a: u64) -> u64 {
    let k = 0;
    while k < 32 fuel 32 {
        if neb_g[o + k] != load8(a + k) { return 0; }
        k = k + 1;
    }
    return 1;
}

// Mode 3: instructions:u (perf_event_open) of rcw_cls_orig and of rcw_cls
// on the transaction under T15 (fork 19), then of main's and this change's
// pr_cls_nonce, pr_fee_class and imp_is_payment: "m <line> <bytes> <ref>
// <new> <classified> <general ref> <general new>".
@grant(decode) @span(j, RCW_SZ, p, n) fn neb_measure(j: u64, p: u64, n: u64, line: u64) -> u64 {
    if imp_ins_fd == 0 {
        let i = 0;
        while i < 128 fuel 128 { neb_pa[i] = 0; i = i + 1; }
        neb_pa[4] = 128;      // size
        neb_pa[8] = 1;        // PERF_COUNT_HW_INSTRUCTIONS
        neb_pa[40] = 96;      // exclude_kernel, exclude_hv
        let fd = neb_perf_open();
        if fd >= 65536 {
            put(110); put(111); put(10); flush();
            return 1;
        }
        imp_ins_fd = wadd(fd, 1);
    }
    store64(rcw_ctl(), 20);
    neb_clear(j);
    let t = neb_decode(p, n);
    let a0 = imp_ins_now();
    rcw_cls_orig(t, j, n);
    let a1 = imp_ins_now();
    neb_clear(j);
    t = neb_decode(p, n);
    let b0 = imp_ins_now();
    rcw_cls(t, j, n);
    let b1 = imp_ins_now();
    // the validator's own classification paths (pr_classify's), main's and
    // this change's
    w_copy(pr_from, j + 32);
    let g0 = imp_ins_now();
    pr_cls_nonce_orig(t, 0, Hardfork.T15, j + 32, j + 96);
    pr_fee_class_orig(t, 0, Hardfork.T15);
    imp_is_payment_orig(t, Hardfork.T15);
    let g1 = imp_ins_now();
    pr_cls_nonce(t, 0, Hardfork.T15, j + 32, j + 96);
    pr_fee_class(t, 0, Hardfork.T15);
    imp_is_payment(t, Hardfork.T15);
    let g2 = imp_ins_now();
    put(109); put(32); put_num(line); put(32); put_num(n); put(32); put_num(wsub(a1, a0)); put(32); put_num(wsub(b1, b0)); put(32); put_num(load64(j + 128));
    put(32); put_num(wsub(g1, g0)); put(32); put_num(wsub(g2, g1)); put(10);
    return 0;
}

// ---- main's general paths before node/enc_bnd.tl, renamed _orig ----

@grant(decode) fn pr_cls_nonce_orig(t: u64, s: u64, hf: Hardfork, snd: u64, h32: u64) -> u64 {
    if s >= MP_N { rt_fatal(97); return 0; }
    let ty = TxType(pool_o(t));
    let c = pool_v(t);
    pr_va[s] = 0;
    pr_vb[s] = 0;
    pr_non[s] = 0;
    pr_nchk[s] = PrNonce.None;
    let nf = 1;
    if ty == TxType.Legacy {
        nf = 0;
    } else if ty == TxType.Tempo {
        nf = 7;
        let fb = fld(c, 8);
        let fa = fld(c, 9);
        if pool_l(fb) <= 8 { pr_vb[s] = pool_v(fb); }
        if pool_l(fa) <= 8 { pr_va[s] = pool_v(fa); }
    }
    let f = fld(c, nf);
    if pool_l(f) > 8 { return 0; }
    pr_non[s] = pool_v(f);
    pr_nchk[s] = PrNonce.Acct;
    if ty != TxType.Tempo { return 0; }
    let nk = fld(c, T_NONCE_KEY);
    let nl = pool_l(nk);
    if nl > 32 {
        pr_nchk[s] = PrNonce.None;
    } else if nl != 0 && pr_is_max(nk) == 1 && hf_at(hf, Hardfork.T1) {
        pr_nchk[s] = PrNonce.Exp;
        let o = pr_xh_at(s);
        if hf_before(hf, Hardfork.T1B) {
            mem_copy(o, h32, 32);
        } else if tx_sigenc(t) != 0 || wp + 20 > MP_MAXTX + 64 {
            pr_nchk[s] = PrNonce.None;
        } else {
            let n = wp;
            let x = pr_xbufm();
            mem_copy(x, wb, n);
            mem_copy(mem_sl(x, PR_XBUF, n, 20), snd, 20);
            keccak256(x, n + 20, o);
        }
    } else if nl != 0 {
        pr_nchk[s] = PrNonce.TwoD;
        let kp = pr_nkey_at(s);
        hd_zero(kp, 32);
        mem_copy(mem_sl(kp, 32, 32 - nl, nl), pool_o(nk), nl);
    }
    return 0;
}

fn pr_fee_class_orig(t: u64, s: u64, hf: Hardfork) -> u64 {
    if s >= MP_N { rt_fatal(97); return 0; }
    pr_fk[s] = PrFee.None;
    let ty = TxType(pool_o(t));
    let c = pool_v(t);
    let pf = 3;
    if ty == TxType.Legacy {
        pf = 1;
    } else if ty == TxType.Eip2930 || ty == TxType.Tempo {
        pf = 2;
    }
    na_span(bufaddr(pr_w), fld(c, pf));
    hd_spend(pr_maxw_at(s), pr_g[s], bufaddr(pr_w));
    let snd = pr_from_at(s);
    let pay = pr_payer_at(s);
    mem_copy(pay, snd, 20);
    let tk = pr_ftok_at(s);
    let aa = ty == TxType.Tempo;
    if aa && pool_p(fld(c, T_FEE_PAYER)) != 0 {
        if tx_fee_payer_hash(t, snd, bufaddr(pr_k)) != 0 {
            return 1;
        }
        if sh_r == 0 || sh_s == 0 { exit(99); }   // tx_fee_payer_hash ran sh_init, which allocated them
        let e = secp256k1_recover(bufaddr(pr_k), sh_recid, sh_r, sh_s, pay);
        if e == 1 {
            return 1;                // the crypto hook is unavailable: not checked
        }
        if e != 0 {
            return 2;                // InvalidFeePayerSignature
        }
        if hf_at(hf, Hardfork.T2) && mem_eq(pay, snd, 20) == 1 {
            return 2;                // SelfSponsoredFeePayer
        }
    }
    let self_pay = mem_eq(pay, snd, 20);
    if aa {
        let ft = fld(c, T_FEE_TOKEN);
        if pool_p(ft) != 0 {
            if pool_l(ft) != 20 {
                return 1;
            }
            mem_copy(tk, pool_o(ft), 20);
            pr_fk[s] = PrFee.Fixed;
            return 1;
        }
    }
    hd_calls_of_orig(t);
    if hd_ncalls == 0 {
        return 1;
    }
    let to0 = hd_cto[0];
    // setUserToken(token) to the fee manager (not 0x76, the sender pays):
    // the token it sets, read from the calldata (alloy's abi_decode: the
    // low 20 bytes of the word, trailing bytes allowed)
    if aa == 0 && to0 != 0 && hd_eq(to0, hd_a_fm, 20) == 1 && hd_clen[0] >= 36 && hd_sel(0) == 0xe7897444 {
        mem_copy(tk, mem_sl(hd_cdata_at(0, 36), 36, 16, 20), 20);
        pr_fk[s] = PrFee.Fixed;
        return 1;
    }
    // TIP-20 transfers to one token name it (a 0x76 tx's only when its
    // sender pays)
    let can = 1;
    if to0 == 0 || hd_is_tip20(hd_cto_at(0)) == 0 || (aa && self_pay == 0) {
        can = 0;
    }
    let j = 0;
    while can == 1 && j < hd_ncalls && j < 1024 fuel 1024 {
        let sl = hd_sel(j);
        if hd_cto[j] == 0 || hd_eq(hd_cto[j], to0, 20) == 0 {
            can = 0;
        } else if sl != 0xa9059cbb && sl != 0x95777d59 {
            if hf_at(hf, Hardfork.T7) || sl != 0x940a4e45 {
                can = 0;
            }
        }
        j = j + 1;
    }
    if can == 1 {
        mem_copy(tk, to0, 20);
        pr_fk[s] = PrFee.Infer;
        return 1;
    }
    // swapExactAmountIn / swapExactAmountOut(tokenIn, tokenOut, uint128,
    // uint128) on the DEX (a 0x76 tx's only call): tokenIn
    if to0 != 0 && hd_eq(to0, hd_a_dex, 20) == 1 && (aa == 0 || hd_ncalls == 1) && hd_clen[0] >= 132 {
        let sw = hd_sel(0);
        if sw == 0xf8856c0f || sw == 0xf0122b75 {
            mem_copy(tk, mem_sl(hd_cdata_at(0, 36), 36, 16, 20), 20);
            pr_fk[s] = PrFee.Dex;
            return 1;
        }
    }
    pr_fk[s] = PrFee.Fall;
    return 1;
}

fn hd_calls_of_orig(tx: u64) -> u64 {
    let ty = TxType(pool_o(tx));
    let s = pool_v(tx);
    hd_ncalls = 0;
    if ty == TxType.Tempo {
        let cs = fld(s, 4);
        let k = 0;
        while k < pool_l(cs) && k < 1024 fuel 1024 {
            let c = fld(cs, k);
            let tf = fld(c, 0);
            hd_cto[k] = 0;
            hd_ctol[k] = 0;
            if pool_p(tf) != 0 {
                hd_cto[k] = pool_o(tf);
                hd_ctol[k] = pool_l(tf);
            }
            let df = fld(c, 2);
            hd_cdata[k] = pool_o(df);
            hd_clen[k] = pool_l(df);
            k = k + 1;
        }
        hd_ncalls = k;
        return 0;
    }
    let fto = 3;
    let fd = 5;
    if ty == TxType.Eip2930 {
        fto = 4; fd = 6;
    } else if ty == TxType.Eip1559 || ty == TxType.Eip7702 {
        fto = 5; fd = 7;
    }
    let tf = fld(s, fto);
    hd_cto[0] = 0;
    hd_ctol[0] = 0;
    if pool_p(tf) != 0 {
        hd_cto[0] = pool_o(tf);
        hd_ctol[0] = pool_l(tf);
    }
    let df = fld(s, fd);
    hd_cdata[0] = pool_o(df);
    hd_clen[0] = pool_l(df);
    hd_ncalls = 1;
    return 0;
}

fn imp_is_payment_orig(t: u64, hf: Hardfork) -> u64 {
    let ty = TxType(pool_o(t));
    let c = pool_v(t);
    // (to, input, access list, 7702 authorization list) field indexes
    let ito = 3;
    let iin = 5;
    let ial = 0;
    let iau = 0;
    if ty == TxType.Eip2930 {
        ito = 4; iin = 6; ial = 7;
    } else if ty == TxType.Eip1559 {
        ito = 5; iin = 7; ial = 8;
    } else if ty == TxType.Eip7702 {
        ito = 5; iin = 7; ial = 8; iau = 9;
    }
    if hf_before(hf, Hardfork.T5) {
        // is_payment_v1: the TIP-20 prefix on to; every call for a 0x76 tx.
        if ty == TxType.Tempo {
            let cs = fld(c, 4);
            let nc = pool_l(cs);
            if nc > IMP_MAX_TX {
                rt_fatal(97);    // more calls than the loop's fuel
                return 0;
            }
            let k = 0;
            while k < nc fuel IMP_MAX_TX {
                if imp_to_tip20_orig(fld(wadd(pool_v(cs), k), 0)) == 0 {
                    return 0;
                }
                k = k + 1;
            }
            return 1;
        }
        return imp_to_tip20_orig(fld(c, ito));
    }
    let maxtr = 0;
    if hf_at(hf, Hardfork.T15) {
        maxtr = MAX_PAYMENT_TRAILING;
    }
    if ty == TxType.Tempo {
        let cs = fld(c, 4);
        let nc = pool_l(cs);
        if nc == 0 || pool_l(fld(c, 5)) != 0 || pool_l(fld(c, T_AUTHS)) != 0 {
            return 0;
        }
        if nc > IMP_MAX_TX {
            rt_fatal(97);        // more calls than the loop's fuel
            return 0;
        }
        let ka = fld(c, T_KEYAUTH);
        if pool_p(ka) == 1 {
            enc_init();
            enc_field(DEC_DEP, ka);
            if wp > KEY_AUTH_MAX_RLP {
                return 0;
            }
        }
        let k = 0;
        while k < nc fuel IMP_MAX_TX {
            let call = wadd(pool_v(cs), k);
            if imp_tip1045_call_orig(fld(call, 0), fld(call, 2), maxtr) == 0 {
                return 0;
            }
            k = k + 1;
        }
        return 1;
    }
    if ial != 0 && pool_l(fld(c, ial)) != 0 {
        return 0;
    }
    if iau != 0 && pool_l(fld(c, iau)) != 0 {
        return 0;
    }
    return imp_tip1045_call_orig(fld(c, ito), fld(c, iin), maxtr);
}

fn imp_tip1045_call_orig(to: u64, inp: u64, maxtr: u64) -> u64 {
    if pool_p(to) == 0 {
        return 0;
    }
    let a = pool_span(to, 20);
    let n = pool_l(inp);
    if n < 4 {
        return 0;                // (both answer 0 for a call without a selector)
    }
    if imp_is_tip20_orig(a) == 1 {
        return imp_tip20_payment(pool_span(inp, n), n, maxtr);
    }
    if imp_is_chan_orig(a) == 1 {
        return imp_chan_payment_orig(pool_span(inp, n), n, maxtr);
    }
    return 0;
}

@span(p, n) fn imp_chan_payment_orig(p: u64, n: u64, maxtr: u64) -> u64 {
    if n < 4 {
        return 0;
    }
    let s = hd_get32be(p);
    if s == 0xedc53b00 {
        return imp_static_call(p, n, s, 192, maxtr);     // open
    }
    if s == 0xdc48471e {
        return imp_static_call(p, n, s, 256, maxtr);     // topUp
    }
    if s == 0x675402e5 || s == 0x41e2c664 {
        return imp_static_call(p, n, s, 224, maxtr);     // requestClose, withdraw
    }
    if s == 0x97fb5104 {
        return imp_chan_dynamic_orig(p, n, 1);                // settle
    }
    if s == 0x73b57f74 {
        return imp_chan_dynamic_orig(p, n, 2);                // close
    }
    return 0;
}

@span(p, n) fn imp_chan_dynamic_orig(p: u64, n: u64, namt: u64) -> u64 {
    if n > MAX_PAYMENT_CALLDATA || n < 4 {
        return 0;
    }
    let m = n - 4;               // the arguments: p[4..n]
    if namt > 2 {
        return 0;
    }
    let head = 7 + namt + 1;
    if m < 32 * head {
        return 0;
    }
    // ChannelDescriptor { payer, payee, operator, token, salt, authorizedSigner, expiringNonceHash }
    if imp_word_ok_orig(p, n, 0, 12) == 0 || imp_word_ok_orig(p, n, 1, 12) == 0 || imp_word_ok_orig(p, n, 2, 12) == 0 {
        return 0;
    }
    if imp_word_ok_orig(p, n, 3, 12) == 0 || imp_word_ok_orig(p, n, 5, 12) == 0 {
        return 0;
    }
    let k = 0;
    while k < namt fuel 2 {
        if imp_word_ok_orig(p, n, 7 + k, 20) == 0 {
            return 0;
        }
        k = k + 1;
    }
    let ow = 7 + namt;
    if imp_word_ok_orig(p, n, ow, 24) == 0 {
        return 0;
    }
    let oo = 4 + 32 * ow + 24;
    if oo >= n || n - oo < 8 {
        return 0;
    }
    let off = np_be(p + oo, 8);
    if off > m {
        return 0;
    }
    let rest = m - off;
    if rest < 32 {
        return 0;
    }
    let zo = 4 + off;
    if zo >= n || n - zo < 32 {
        return 0;
    }
    if imp_zero(p + zo, 24) == 0 {
        return 0;
    }
    let lo = zo + 24;
    if lo >= n || n - lo < 8 {
        return 0;
    }
    let len = np_be(p + lo, 8);
    if len > rest - 32 {
        return 0;
    }
    let so = zo + 32;
    if so > n {
        return 0;
    }
    if len > n - so {
        return 0;
    }
    if sig_prim_ok(mem_sl(p, n, so, len), len) == 0 {
        return 0;
    }
    return 1;
}

@span(q, m) @pre(w <= 9 && z <= 24) fn imp_word_ok_orig(q: u64, m: u64, w: u64, z: u64) -> u64 {
    let o = 4 + 32 * w;
    if o >= m || m - o < 32 {
        return 0;                // (callers check the head words are there first)
    }
    return imp_zero(q + o, z);
}

@span(a, 12) fn imp_is_tip20_orig(a: u64) -> u64 {
    if load8(a) != 0x20 || load8(a + 1) != 0xc0 {
        return 0;
    }
    return imp_zero(a + 2, 10);
}

@span(a, 20) fn imp_is_chan_orig(a: u64) -> u64 {
    if load8(a) != 0x4d || load8(a + 1) != 0x50 || load8(a + 2) != 0x50 {
        return 0;
    }
    return imp_zero(a + 3, 17);
}

fn imp_to_tip20_orig(to: u64) -> u64 {
    if pool_p(to) == 0 {
        return 0;
    }
    return imp_is_tip20_orig(pool_span(to, 20));
}

@grant(decode) @span(j, RCW_SZ) fn rcw_canon_orig(t: u64, j: u64, len: u64) -> u64 {
    enc_init(); enc_tx_2718(t);
    if wp != len || len > RCW_PAY { return 0; }
    return mem_eq(enc_at(0, len), j + RCW_HDR, len);
}

@grant(decode) @span(j, RCW_SZ) fn rcw_cls_orig(t: u64, j: u64, len: u64) -> u64 {
    let hf1 = load64(rcw_ctl());
    let aa = TxType(pool_o(t)) == TxType.Tempo;
    if hf1 == 0 || (aa && (load8(j + 56) != 0 || srq_n > rcw_qpos || tx_sbn(t) == 1 || pool_p(fld(pool_v(t), T_FEE_PAYER)) != 0)) { return 0; }
    store64(bufaddr(neb_hw), hf1 - 1);   // rcw_ctl holds the ordinal + 1
    let hf = hf_load(bufaddr(neb_hw));
    if rcw_canon_orig(t, j, len) == 0 || imp_is_system(t) == 1 { return 0; }
    pr_g[0] = imp_tx_gaslim(t);
    w_copy(pr_from, j + 32);         // 32-byte cells: slot 0's padding is the worker's scratch
    pr_cls_nonce_orig(t, 0, hf, j + 32, j + 96);
    if pr_fee_class_orig(t, 0, hf) != 1 { return 0; }
    store64(j + 160, pr_non[0]); store64(j + 168, pr_nchk[0]);
    store64(j + 136, pr_g[0]); store64(j + 144, pr_tx_maxfee(t));
    store64(j + 152, imp_is_payment_orig(t, hf)); store64(j + 176, pr_fk[0]);
    w_copy(j + 184, pr_ftok);        // its bytes 204..216 are read by nobody
    w_copy(j + 216, pr_maxw);
    if aa {
        store64(j + RCW_A_VA, pr_va[0]); store64(j + RCW_A_VB, pr_vb[0]);
        w_copy(j + RCW_A_PAY, pr_payer);   // its last 12 bytes: RCW_A_H's, written next
        let hs = pr_nkey;            // a 2D nonce's key, or an expiring one's replay hash
        if pr_nchk[0] == PrNonce.Exp { hs = pr_xh; hd_seen_pair(j + RCW_A_XS, pr_xh_at(0), mem_sl(pr_xbufm(), PR_XBUF, 0, 64)); }
        w_copy(j + RCW_A_H, hs);
        store64(j + RCW_A_ON, 1); prl_job(j);   // node/pr_lane.tl
    }
    store64(j + RCW_C_HF, hf1);
    return 0;
}
