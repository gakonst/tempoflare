// node/admok.tl: AdmOk, the token for an entry a recovery worker classified
// off the serial thread (node/propose.tl rcw_cls, since c8f337a7), and the
// one path that takes such an entry into the selection's pr_* arrays.
//
// The worker wrote its result into its job in the rcw ring, a MAP_SHARED
// mapping the workers keep writing while the thread reads it. So the TOCTOU
// rule (docs/ARCHITECTURE.md, "Units and sealed types"): ak_take copies the
// job's header out of the ring into the thread's own ak_rec first (one
// memmove), ak_ok checks that copy's stamp (the job of entry s, done, the
// tx hash mp_h[s], classified under fork hf, sender recovered), and the
// token names that checked copy of entry s. ak_fill, the take, reads only
// the copy: it fills the pr_* fields pr_classify would, with no decode,
// re-encode or re-hash of the transaction, and holds no @grant(decode), so
// vt_decode, enc_tx_2718, tx_sigenc or tx_sighash there is error 90.
// node/propose.tl's pr_classify calls ak_admit and links the entry after.
// Linked after node/propose.tl in every build that links it.
@deterministic;

sealed AdmOk = ak_ok(s);

var ak_rec: [u8; 448];             // RCW_HDR bytes: the private copy of one job's header
var ak_s: u64;                     // the entry the copy is of (MP_N: none)
var ak_hf1: u64;                   // the fork + 1 it must have been classified under
var ak_t: [u8; 32];                // ak_put20's scratch cell

// Word k of the copy (the job's bytes 8k..8k+8).
@total fn ak_w(k: u64) -> u64 {
    if k >= 56 {
        return 0;
    }
    return mem_ld64(bufaddr(ak_rec), 56, k);
}

// Copies entry s's job (rcw_res, which rcw_state just found done) out of
// the shared ring into ak_rec, for fork hf: its RCW_HDR bytes as 14 32-byte
// cells (a job is RCW_SZ = 42 cells, the ring 32-byte aligned).
// @insns: its static bound when it got one (2026-11-29), a ratchet that
// only goes down; target 600 (14 cells, 0.15 us at 4 GHz).
@insns(1084)
@ensures(result == 0 && ak_s <= MP_N)
@modifies(ak_s, ak_hf1, ak_rec)
@total fn ak_take(s: u64, hf: u64) -> u64 {
    ak_s = MP_N;
    if rcw_res == 0 || s >= MP_N {
        return 0;
    }
    let b = bufaddr(ak_rec);
    let k = 0;
    while k < 14 fuel 14 {
        w_copy(wadd(b, 32 * k), wadd(rcw_res, 32 * k));
        k = k + 1;
    }
    ak_s = s;
    ak_hf1 = wadd(hf, 1);
    return 0;
}

// The predicate: ak_rec is entry s's own job, done, for its bytes (tx hash
// mp_h[s]), classified under fork ak_hf1 - 1 with its sender recovered.
// Reads only the copy and the thread's own memory.
@ensures(result <= 1)
@modifies(ak_rec)
@total fn ak_ok(s: u64) -> u64 {
    if s >= MP_N || s != ak_s || ak_hf1 == 0 {
        return 0;
    }
    let jp = rcw_jp[s];
    if jp == 0 || ak_w(0) != jp || ak_w(1) != jp {
        return 0;
    }
    if ak_w(3) != IfRes.Ok || ak_w(RCW_C_HF / 8) != ak_hf1 {
        return 0;
    }
    let h = mp_hash_of(s);
    if ak_w(12) != mem_ld64(h, 4, 0) || ak_w(13) != mem_ld64(h, 4, 1) {
        return 0;
    }
    return ak_w(14) == mem_ld64(h, 4, 2) && ak_w(15) == mem_ld64(h, 4, 3);
}

// The 20 bytes at s into the first 20 of the 32-byte cell at d (one of
// propose.tl's MP_N * 32-byte blocks), its last 12 kept: the cell is read
// and written whole (w_copy) through ak_t.
@span(s, 20) fn ak_put20(d: u64, s: u64) -> u64 {
    let t = bufaddr(ak_t);
    w_copy(t, d);
    store64(t, load64(s));
    store64(t + 8, load64(s + 8));
    store64(t + 12, load64(s + 12));
    return w_copy(d, t);
}

// pr_classify's fields of entry a from its worker's classification (the
// copy's words at the job offsets rcw_cls wrote): entry a is MpState.Ok, 1.
// Fixed-size copies only (ak_put20, w_copy), so its cost has a bound; the
// sender cache's copy of the sender is pr_classify's (sc_put, after it).
// @insns: its static bound when it got one (2026-11-29), a ratchet that
// only goes down; target 400 (0.1 us of the serial chain's 8 us a
// transaction at 4 GHz).
@insns(1390)
@ensures(result <= 1)
@total fn ak_fill(a: AdmOk) -> u64 {
    if a >= MP_N {
        return 0;
    }
    let r = bufaddr(ak_rec);
    let o = a * 32;
    ak_put20(wadd(pr_from, o), mem_sl(r, RCW_HDR, 32, 20));
    pr_g[a] = ak_w(17);
    pr_mf[a] = ak_w(18);
    pr_bfc[a] = 0;
    pr_pay[a] = ak_w(19);
    pr_hf[a] = ak_hf1;
    pr_hs[a] = 1;
    pr_nchk[a] = ak_w(21);
    pr_non[a] = ak_w(20);
    pr_kc[a] = PrKey.None;
    pr_va[a] = 0;
    pr_vb[a] = 0;
    pr_gapc[a] = 0;
    pr_feec[a] = 0;
    pr_timec[a] = 0;
    ak_put20(wadd(pr_payer, o), mem_sl(r, RCW_HDR, 32, 20));
    if ak_w(RCW_A_ON / 8) == 1 {
        pr_va[a] = ak_w(RCW_A_VA / 8);
        pr_vb[a] = ak_w(RCW_A_VB / 8);
        ak_put20(wadd(pr_payer, o), mem_sl(r, RCW_HDR, RCW_A_PAY, 20));
        // the replay hash or the nonce key: each read only under its check
        w_copy(wadd(pr_xh, o), wadd(r, RCW_A_H));
        w_copy(wadd(pr_nkey, o), wadd(r, RCW_A_H));
        // an expiring one's seen slot and hashed key (rcw_cls's hd_seen_pair),
        // kept with the replay hash and the mempool hash they are for (pr_seen
        // uses them only while both still match the entry's)
        if pr_nchk[a] == PrNonce.Exp && pr_xs != 0 {
            let x = wadd(pr_xs, a * 128);
            w_copy(x, wadd(r, RCW_A_XS));
            w_copy(wadd(x, 32), wadd(r, RCW_A_XS + 32));
            w_copy(wadd(x, 64), wadd(r, RCW_A_H));
            w_copy(wadd(x, 96), mp_hash_of(a));
        }
        prl_take(a, r);              // its fee payer's balance slot: node/pr_lane.tl
    }
    pr_fk[a] = ak_w(22);
    ak_put20(wadd(pr_ftok, o), mem_sl(r, RCW_HDR, 184, 20));
    w_copy(wadd(pr_maxw, o), wadd(r, 216));
    rcw_jp[a] = 0;
    vt_n_rcw_hit = wadd(vt_n_rcw_hit, 1);
    vt_n_rcw_cls = wadd(vt_n_rcw_cls, 1);
    mp_st[a] = MpState.Ok;
    return 1;
}

// Entry s from its worker's job (rcw_state(s) 1, rcw_res the job) under
// fork hf: 1 taken (pr_classify then links it), 0 when the copy does not
// check (pr_classify classifies it itself).
// @insns: its static bound when it got one (2026-11-29), a ratchet that
// only goes down; target 1,000 (0.25 us at 4 GHz).
@insns(2505)
@ensures(result <= 1)
@total fn ak_admit(s: u64, hf: u64) -> u64 {
    ak_take(s, hf);
    if ak_ok(s) == 0 {
        return 0;
    }
    return ak_fill(s);
}
