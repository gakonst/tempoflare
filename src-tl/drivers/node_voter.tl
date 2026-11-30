// Voter hook driver (node lane): runs node/voter.tl's validator hooks over
// a vector file (node/fetch.sh lines with A/S/W prestate and witnesses, as
// drivers/node_import.tl reads). The first block anchors the node; for each
// later block, in order:
//   vt_node_verify of a digest whose bytes never arrived     -> must be 2
//   vt_node_block + vt_node_verify of the block with one state-root byte flipped
//                                                         -> must be 0
//   vt_node_block + vt_node_verify(tip, digest) of the block    -> 1 expected
//   vt_node_certify(digest)                                  -> 1 expected
//   vt_node_finalized(digest, 0, number, 0, 0)               -> tip moves
// Every eighth block (number 1 mod 8) is only held and then certified:
// vt_node_certify verifies a held block itself (a restarted validator's
// notarize vote comes from its journal, so it never verified the block it
// must certify) and must give 1 (certify_held of certify_held_tried).
// It prints one summary line (plus "vbad <number> <verify> <code>" for a
// real block that did not verify, "vneg <number> <verify>" for a mutant
// that was not rejected).
//
// Before a block is verified, vt_node_propose builds on its parent with the
// block's timestamp, beneficiary, extra data and consensus context, which
// must give the same block (same digest). For a block with transactions
// the mempool (node/mempool.tl) is fed first, in this order: a copy of the
// block's first tx with its last byte flipped (its signature: the build
// must strike it and execute again without it), bytes that are no
// transaction (refused when decoded), the block's transactions in order,
// the first one again (a duplicate), the previous block's first tx
// (already included: refused) and the first tx of the block before that
// with its inclusion forgotten (mp_unseen: as if included past the ring of
// remembered hashes), which the selection must drop for its used nonce
// (nonce_stale) unless it is a 0x76 tx with a nonce key. The summary
// counts these builds (txblock_tried, txblock_match) and the mempool's
// counters. A "P <hex>" line adds those bytes to the mempool right away (a
// transaction only sent to this validator, ahead of the next block's).

var wv: [u8; 704] = "voter blocks valid invalid pending final finfail neg_rejected neg_total missing_pending certified vbad vneg baddig propose_tried propose_match pbad propose_held propose_held_match txblock_tried txblock_match txs_built build_retry mp_in mp_dup mp_inc mp_bad mp_seen mp_strike build_empty certify_held_tried certify_held nonce_stale nonce_gap build_skip build_cut build_fee build_time build_expired build_fallback propose_ok fed_swapped fed_again nocontext_tried nocontext_same decoy_tried decoy_built decoy_match self_kept exec cached build_basefee journal_max rcw_taken ";

var pout: [u8; 64];
var pdec: [u8; 64];         // a decoy proposal's digest
var n_dtry: u64;
var n_dbuilt: u64;
var n_dmatch: u64;
var n_ptry: u64;
var n_pmatch: u64;
var dg2: [u8; 64];
var pa: [u8; 64];
var pb: [u8; 64];
var n_blocks: u64;
var n_ok: u64;
var n_neg: u64;
var n_neg_ok: u64;
var n_miss_ok: u64;
var n_cert: u64;
var anchored: u64;
// Every fourth block (number 1 mod 4) is only held (vt_node_block, never
// verified or finalized on its own): the next block's proposal is built on
// that unverified parent (vt_node_propose verifies it first) and must match.
var held: [u8; 64];
var held_on: u64;
var n_phtry: u64;
var n_phmatch: u64;
var n_chtry: u64;
var n_chold: u64;
// vo_ahead: verified blocks certified with their timestamp an hour ahead of
// the local clock, those that gave 2 (pending), and those that gave 1 again
// once it was back at their own.
var n_atry: u64;
var n_apend: u64;
var n_aback: u64;

var n_txtry: u64;
var n_txmatch: u64;
var ptx: u64;               // the previous block's first tx (MP_MAXTX)
var ptx_n: u64;
var pptx: u64;              // the first tx of the block before that (MP_MAXTX)
var pptx_n: u64;
var hh: [u8; 32];           // scratch
var xb: u64;                // extra data of the block being rebuilt (65536)
var mt: [u8; MP_MAXTX];     // a mutated tx
var junk: [u8; 4] = "0000";
// Adjacent txs of one sender on its account nonce are fed in swapped order
// (n_swap); the last fed block's 0x76 txs on a nonce key are fed again
// (n_refeed, at most 256, PRV_CAP bytes).
const PRV_CAP = 1048576;
var prv: u64;
var prv_len: [u64; 256];
var prv_n: u64;
var n_swap: u64;
var n_refeed: u64;
var n_pok: u64;
var n_nctry: u64;
var n_ncsame: u64;
const BT_N = 4096;
const BT_B = 131072;        // BT_N * 32
var bt: [u8; BT_B];         // the block's tx hashes
var sa: [u8; 32];
var sb: [u8; 32];
var vo_h32: [u8; 32];       // a selected tx's hash
var vo_bhb: [u8; 64];       // the 64 bytes bh points at
var vo_tmpb: [u8; 64];      // the 64 bytes tmp points at
// Argument 2: finalize each block that many blocks late (lag), so every
// verification and proposal runs on a chain of unfinalized ancestors, as
// on a loaded validator. Each real verification and proposal is timed
// (the "bench" line: p50 / p99 / max in microseconds).
const VO_TN = 8192;
var lag: u64;
var vo_nw: u64;                   // argument 3: recovery workers
var first: u64;
var head: [u8; 32];         // the last block given (verified or held)
var parb: [u8; 32];         // its copy, the parent
var ring: [u8; 8192];       // 256 * 32: digests by number
var vo_clk: [u8; 16];
var vo_vt: [u8; 65536];     // VO_TN samples (8 * VO_TN)
@capacity(VO_TN, drop) var vo_vn: u64;
var vo_bt: [u8; 65536];
@capacity(VO_TN, drop) var vo_bn: u64;
var vo_nt: [u8; 65536];     // the state-root mutants' verifications: a block
@capacity(VO_TN, drop) var vo_nn: u64;            // executed in full on its ancestors
var vo_t0: u64;


fn vo_us() -> u64 {
    let c = bufaddr(vo_clk);
    syscall6(228, 1, c, 0, 0, 0, 0);
    return wadd(wmul(load64(c), 1000000), load64(c + 8) / 1000);
}

// Sorts a[0..n) and prints " <name>_n= <name>_p50_us= _p99_us= _max_us=".
fn vo_pct(a: u64, n: u64, c0: u64, c1: u64) -> u64 {
    let i = 1;
    while i < n fuel VO_TN {
        let v = load64(a + 8 * i);
        let j = i;
        while j > 0 && load64(a + 8 * (j - 1)) > v fuel VO_TN {
            store64(a + 8 * j, load64(a + 8 * (j - 1)));
            j = j - 1;
        }
        store64(a + 8 * j, v);
        i = i + 1;
    }
    let k = 0;
    while k < 4 fuel 4 {
        put(' '); put(c0); put(c1); put('_');
        let v = 0;
        if k == 0 {
            put('n'); v = n;
        } else if n > 0 {
            let q = n - 1;
            if k == 1 {
                put('p'); put('5'); put('0'); q = (n - 1) / 2;
            } else if k == 2 {
                put('p'); put('9'); put('9'); q = (n - 1) * 99 / 100;
            } else {
                put('m'); put('a'); put('x');
            }
            v = load64(a + 8 * q);
        }
        if k > 0 {
            put('_'); put('u'); put('s');
        }
        put('=');
        put_num(v);
        k = k + 1;
    }
    return 0;
}

// 1 when decoded tx t uses its sender's account nonce (not a 0x76 nonce key).
fn vo_acct(t: u64) -> u64 {
    if TxType(pool_o(t)) != TxType.Tempo {
        return 1;
    }
    return pool_l(fld(pool_v(t), T_NONCE_KEY)) == 0;
}

fn wvw(k: u64) -> u64 {
    let i = 0;
    while k > 0 && i < 703 fuel 704 {
        if wv[i] == ' ' {
            k = k - 1;
        }
        i = i + 1;
    }
    while i < 704 && wv[i] != ' ' fuel 704 {
        put(wv[i]);
        i = i + 1;
    }
    return 0;
}

fn kv(k: u64, v: u64) -> u64 {
    put(' ');
    wvw(k);
    put('=');
    put_num(v);
    return 0;
}

// The parent a block is verified and proposed on: the tip, the held block,
// or (with a lag) a copy of the last block given.
@span(return, 32) fn vo_parent(num: u64) -> u64 {
    let f = first;
    if lag > 0 && num > f && num - f > 1 {
        mem_copy(bufaddr(parb), bufaddr(head), 32);
        return bufaddr(parb);
    }
    if held_on == 1 {
        return bufaddr(held);
    }
    return bufaddr(vt_tip);
}

// The block's bytes are at raw (len), bh holds its digest; r2 is the
// RAW_CAP-byte copy for its mutant.
@grant(decode) @span(r2, RAW_CAP) fn do_block(num: u64, len: u64, r2: u64) -> u64 {
    n_blocks = wadd(n_blocks, 1);
    if anchored == 0 {
        if vt_anchor(raw, len) == 0 {
            anchored = 1;
            first = num;
        }
        return 0;
    }
    let b = bufaddr(vo_bhb);
    let par = vo_parent(num);
    let d2 = bufaddr(dg2);
    mem_copy(d2, b, 32);
    store8(d2 + 31, load8(d2 + 31) ^ 1);
    if vt_node_verify(par, d2) == 2 {
        n_miss_ok = wadd(n_miss_ok, 1);
    }
    // (not on a held parent: verifying the mutant would verify the parent)
    if held_on == 0 && vt_decode(raw, len) == 0 {
        let so = pool_o(fld(imp_inner(fld(0, 0)), I_STATE_ROOT));
        let rb = raw;
        mem_copy(r2, raw, len);
        let sr = wsub(so, rb);
        if so >= rb && sr < RAW_CAP {
            store8(r2 + sr, load8(r2 + sr) ^ 0x40);
        } else {
            // so - raw trapped below raw (past RAW_CAP it was outside the copy)
            px_exit(70);
            return 0;
        }
        if vt_decode(r2, len) == 0 {
            mem_copy(d2, bufaddr(imp_hash), 32);
            vt_node_block(d2, r2, len);
            n_neg = wadd(n_neg, 1);
            let tn = vo_us();
            let r2v = vt_node_verify(par, d2);
            if vo_nn < VO_TN {
                store64(bufaddr(vo_nt) + 8 * vo_nn, wsub(vo_us(), tn));
                vo_nn = vo_nn + 1;
            }
            if r2v == 0 {
                n_neg_ok = wadd(n_neg_ok, 1);
            } else {
                wvw(12);
                put(' ');
                put_num(num);
                put(' ');
                put_num(r2v);
                put('\n');
            }
        }
    }
    // Our proposal with the block's timestamp, context, beneficiary and
    // extra data (and its transactions in the mempool) must be the same
    // block. (not for a held block: our own proposal would be the same
    // block, verified)
    // A block without a consensus context (a --dev chain's) came out the
    // same only from T14 (no proposer key: no context, node/propose.tl
    // pr_block_w); the proposal must carry the block's transactions, in its
    // order, either way (nocontext_same of nocontext_tried).
    if num % 4 != 1 && vt_decode(raw, len) == 0 && pool_l(fld(0, 0)) >= 4 {
        let hdr = fld(0, 0);
        let hasc = pool_l(hdr) >= 5;
        let inner = imp_inner(hdr);
        let ms = imp_ms(hdr);
        let pview = num;
        vt_ctx_epoch = 0;
        vt_ctx_pview = 0;
        hd_zero(bufaddr(vt_ctx_leader), 32);
        if hasc {
            let c = fld(hdr, 4);
            pview = pool_v(fld(c, 1));
            vt_ctx_epoch = pool_v(fld(c, 0));
            vt_ctx_pview = pool_v(fld(c, 2));
            mem_copy(bufaddr(vt_ctx_leader), pool_o(fld(c, 3)), 32);
        }
        mem_copy(vt_fee_recipient, pool_o(fld(inner, I_BENEFICIARY)), 20);
        let xf = fld(inner, I_EXTRA);
        vt_extra_n = pool_l(xf);
        mem_copy(xb, pool_o(xf), pool_l(xf));
        vt_extra = xb;
        let txs = fld(0, B_TXS);
        let ntx = pool_l(txs);
        let tx0 = pool_v(txs);
        let bk = 0;
        while bk < ntx && bk < BT_N fuel BT_N {
            enc_init();
            enc_tx_2718(wadd(tx0, bk));
            keccak256(wb, wp, bufaddr(bt) + bk * 32);
            bk = bk + 1;
        }
        if ntx > 0 {
            n_txtry = wadd(n_txtry, 1);
            enc_init();
            enc_tx_2718(tx0);
            let m = bufaddr(mt);
            let mn = wp;
            // (a tx past MP_MAXTX is refused by mp_add whatever its bytes)
            if mn <= MP_MAXTX {
                mem_copy(m, wb, mn);
            }
            if mn >= 1 && mn <= MP_MAXTX {
                let mo = mn - 1;
                store8(m + mo, load8(m + mo) ^ 0x55);
            }
            mp_add(m, mn);
            mp_add(bufaddr(junk), 3);
            let k = 0;
            while k < ntx && k < 65536 fuel 65536 {
                let t = wadd(tx0, k);
                let t1 = wadd(t, 1);
                @ignore("a sender that cannot be recovered skips the swap") if k + 1 < ntx && vo_acct(t) == 1 && vo_acct(t1) == 1 && recover_sender(t, bufaddr(sa)) == IfRes.Ok && recover_sender(t1, bufaddr(sb)) == IfRes.Ok && mem_eq(bufaddr(sa), bufaddr(sb), 20) == 1 {
                    // the next nonce first: parked until this one is taken
                    enc_init();
                    enc_tx_2718(t1);
                    mp_add(wb, wp);
                    n_swap = wadd(n_swap, 1);
                }
                enc_init();
                enc_tx_2718(t);
                mp_add(wb, wp);
                if k == 0 {
                    mp_add(wb, wp);
                }
                k = k + 1;
            }
            if k < ntx {
                // the old loop's fuel (65536) ran out
                px_exit(70);
                return 0;
            }
            if ptx_n > 0 {
                mp_add(ptx, ptx_n);
            }
            if pptx_n > 0 {
                keccak256(pptx, pptx_n, bufaddr(hh));
                mp_unseen(bufaddr(hh));
                mp_add(pptx, pptx_n);
            }
            // the last fed block's 0x76 txs on a nonce key, their
            // inclusion forgotten: a used 2D nonce, an expiring nonce
            // seen or expired
            let r = 0;
            let ro = 0;
            while r < prv_n fuel 256 {
                keccak256(wadd(prv, ro), prv_len[r], bufaddr(hh));
                mp_unseen(bufaddr(hh));
                mp_add(wadd(prv, ro), prv_len[r]);
                n_refeed = wadd(n_refeed, 1);
                ro = wadd(ro, prv_len[r]);
                r = r + 1;
            }
            prv_n = 0;
            ro = 0;
            k = 0;
            while k < ntx && k < 65536 && prv_n < 256 fuel 65536 {
                let t = wadd(tx0, k);
                if vo_acct(t) == 0 {
                    enc_init();
                    enc_tx_2718(t);
                    let w = wp;
                    if w <= PRV_CAP {
                        let lim = PRV_CAP - w;
                        if ro <= lim {
                            mem_copy(wadd(prv, ro), wb, w);
                            prv_len[prv_n] = w;
                            prv_n = prv_n + 1;
                            ro = ro + w;
                        }
                    }
                }
                k = k + 1;
            }
            mem_copy(pptx, ptx, ptx_n);
            pptx_n = ptx_n;
            enc_init();
            enc_tx_2718(tx0);
            mem_copy(ptx, wb, wp);
            ptx_n = wp;
        }
        n_ptry = wadd(n_ptry, 1);
        if held_on == 1 {
            n_phtry = wadd(n_phtry, 1);
        }
        // Every block with transactions numbered 3 mod 8: first a decoy
        // proposal of ours in another view, verified like any proposal and
        // never finalized (as one nullified); its transactions must stay
        // in the mempool, so the real proposal still comes out as the block.
        // the workers fork once the chain is loaded (as the validator's
        // node_start, after imp_init)
        if vo_nw > 0 && rcw_n == 0 {
            rcw_start(vo_nw);
        }
        rcw_dispatch();
        rcw_drain();
        let decoy = 0;
        if ntx > 0 && num % 8 == 3 {
            n_dtry = wadd(n_dtry, 1);
            if vt_node_propose(par, wadd(pview, 1000000), ms, bufaddr(pdec)) == 1 && pr_nsel == ntx && mem_eq(bufaddr(pdec), b, 32) == 0 {
                n_dbuilt = wadd(n_dbuilt, 1);
                decoy = 1;
            }
        }
        let t0 = vo_us();
        let pr = vt_node_propose(par, pview, ms, bufaddr(pout));
        if vo_bn < VO_TN {
            store64(bufaddr(vo_bt) + 8 * vo_bn, wsub(vo_us(), t0));
            vo_bn = vo_bn + 1;
        }
        vt_extra_n = 0;
        if pr == 1 {
            n_pok = wadd(n_pok, 1);
            if decoy == 1 && mem_eq(bufaddr(pout), b, 32) == 1 {
                n_dmatch = wadd(n_dmatch, 1);
            }
        }
        if hasc == 0 {
            n_nctry = wadd(n_nctry, 1);
            let same = pr == 1 && pr_nsel == ntx && ntx <= BT_N;
            let i = 0;
            while same && i < ntx && i < BT_N fuel BT_N {
                mem_copy(bufaddr(vo_h32), wadd(mp_h, wmul(pr_sel[i], 32)), 32);
                if mem_eq(bufaddr(vo_h32), bufaddr(bt) + i * 32, 32) == 0 {
                    same = 0;
                }
                i = i + 1;
            }
            if same {
                n_ncsame = wadd(n_ncsame, 1);
            } else if wsub(n_nctry, n_ncsame) <= 5 {
                put('n'); put('c'); put('b'); put('a'); put('d'); put(' ');
                put_num(num); put(' '); put_num(pr); put(' '); put_num(vt_propose_code); put(' ');
                put_num(ntx); put(' '); put_num(pr_nsel); put('\n');
            }
        }
        if pr == 1 && mem_eq(bufaddr(pout), b, 32) == 1 {
            n_pmatch = wadd(n_pmatch, 1);
            if ntx > 0 {
                n_txmatch = wadd(n_txmatch, 1);
            }
            if held_on == 1 {
                n_phmatch = wadd(n_phmatch, 1);
            }
        } else if wsub(n_ptry, n_pmatch) <= 5 {
            wvw(16);
            put(' ');
            put_num(num);
            put(' ');
            put_num(vt_propose_code);
            put(' ');
            put_num(ntx);
            put(' ');
            put_num(pr_nsel);
            put('\n');
        }
    }
    vt_node_block(b, raw, len);
    mem_copy(bufaddr(head), b, 32);
    mem_copy(bufaddr(ring) + (num % 256) * 32, b, 32);
    if num % 4 == 1 {
        mem_copy(bufaddr(held), b, 32);
        held_on = 1;
        if num % 8 == 1 {
            n_chtry = wadd(n_chtry, 1);
            if vt_node_certify(b) == 1 {
                n_chold = wadd(n_chold, 1);
            }
        }
        return 0;
    }
    // with the consensus context the voter sets (the block's own), as a
    // validator verifies a proposal, its own included
    if vt_decode(raw, len) == 0 && pool_l(fld(0, 0)) >= 5 {
        let c = fld(fld(0, 0), 4);
        vt_ctx_epoch = pool_v(fld(c, 0));
        vt_ctx_view = pool_v(fld(c, 1));
        vt_ctx_pview = pool_v(fld(c, 2));
        mem_copy(bufaddr(vt_ctx_leader), pool_o(fld(c, 3)), 32);
        vt_ctx_on = 1;
    }
    let tv = vo_us();
    let r = vt_node_verify(par, b);
    vt_ctx_on = 0;
    if vo_vn < VO_TN {
        store64(bufaddr(vo_vt) + 8 * vo_vn, wsub(vo_us(), tv));
        vo_vn = vo_vn + 1;
    }
    held_on = 0;
    if r == 1 {
        n_ok = wadd(n_ok, 1);
    } else {
        wvw(11);
        put(' ');
        put_num(num);
        put(' ');
        put_num(r);
        put(' ');
        put_num(vt_last_code);
        put('\n');
    }
    if vt_node_certify(b) == 1 {
        n_cert = wadd(n_cert, 1);
    }
    if num % 8 == 2 {
        vo_ahead(b);
    }
    let lg = lag;
    if lg == 0 {
        vt_node_finalized(b, 0, num, 0, 0);
    } else if lg <= num && num - lg > first {
        let nl = num - lg;
        vt_node_finalized(bufaddr(ring) + (nl % 256) * 32, 0, nl, 0, 0);
    }
    return 0;
}

// A verified block is certified only once the local clock reaches its
// timestamp, as tempo's consensus votes for a block only after its local
// clock reaches the block's timestamp (wait_until_timestamp): block b's
// kept timestamp moved an hour past the wall clock must give 2 (not yet),
// and back at its own 1. Prints nothing; main's "clock" line counts them.
@span(b, 32) fn vo_ahead(b: u64) -> u64 {
    let s = vt_find(b);
    if s >= VT_N || vt_st[s] != VtSt.Valid {
        return 0;
    }
    n_atry = wadd(n_atry, 1);
    let ms = vt_ms[s];
    vt_ms[s] = wadd(vt_now_ms(), 3600000);
    if vt_node_certify(b) == 2 {
        n_apend = wadd(n_apend, 1);
    }
    vt_ms[s] = ms;
    if vt_node_certify(b) == 1 {
        n_aback = wadd(n_aback, 1);
    }
    return 0;
}

fn main() -> u64 {
    tempo_schemas();
    let rawb = rt_alloc(RAW_CAP);
    raw = rawb;
    let r2 = rt_alloc(RAW_CAP);
    bh = bufaddr(vo_bhb);
    ptx = rt_alloc(MP_MAXTX);
    pptx = rt_alloc(MP_MAXTX);
    xb = rt_alloc(65536);
    prv = rt_alloc(PRV_CAP);
    // argument 1: seal each build after that many executed txs (the build
    // deadline's cut, made deterministic)
    if argc() > 1 {
        vt_build_maxtx = na_num(1);
    }
    if argc() > 2 {
        lag = na_num(2);
    }
    // argument 3: that many sender recovery workers (propose.tl
    // rcw_start); each proposal waits for them to finish what was posted,
    // so it must come out as without them
    let nw = 0;
    if argc() > 3 {
        nw = na_num(3);
    }
    vo_t0 = vo_us();
    junk[0] = 0x02;
    junk[1] = 0xc1;
    junk[2] = 0xff;
    if_txquiet = 1;
    pr_init();
    mp_enable();
    vo_nw = nw;
    tmp = bufaddr(vo_tmpb);
    let pcb = rt_alloc(1048576);
    read_in();
    let chain = 4217;
    let inited = 0;
    let num = 0;
    let it = 0;
    let done = 0;
    while it < 100000000 fuel 100000000 {
        it = it + 1;
        let tag = get_tag();
        if tag == 0 {
            done = 1;
            break;
        }
        if tag == 'V' {
            // V <fork ordinal> <activation timestamp | n>: the chain spec
            if imp_v_line() != 0 {
                px_exit(41);
            }
        } else if tag == 'C' {
            chain = get_dec();
        } else if tag == 'E' {
            // E <epoch length>: boundaries get the CurrentCommittee system
            // call and, from T15, the DKG outcome check
            let el = get_dec();
            imp_epoch_len = el;
            if_epoch_len = el;
        } else if tag == 'K' {
            skip_line();
        } else if tag == 'B' {
            if inited == 0 {
                imp_init(imp_sched_spec(chain));
                vt_init();
                inited = 1;
            }
            num = get_dec();
            get_hex(bufaddr(vo_bhb), 64);
            get_dec();
            prestate_reset();
        } else if tag == 'T' {
            get_hex(bufaddr(vo_tmpb), 64);
        } else if tag == 'A' {
            get_hex(bufaddr(pa), 64);
            get_hex(bufaddr(pb), 64);
            let pnonce = get_dec();
            let cl = get_hex(pcb, 1048576);
            if cl > 1048576 {
                // get_hex stores at most its cap
                px_exit(70);
                return 0;
            }
            prestate_account(bufaddr(pa), bufaddr(pb), pnonce, pcb, cl);
        } else if tag == 'S' {
            get_hex(bufaddr(pa), 64);
            get_hex(bufaddr(pb), 64);
            get_hex(pcb, 1048576);
            prestate_slot(bufaddr(pa), bufaddr(pb), pcb);
        } else if tag == 'W' {
            let wl = get_hex(pcb, 1048576);
            witness_node(pcb, wl);
        } else if tag == 'H' || tag == 'X' || tag == 'Y' || tag == 'Z' || tag == 'G' {
            skip_line();
        } else if tag == 'P' {
            let pn = get_hex(pcb, 1048576);
            mp_add(pcb, pn);
        } else if tag == 'F' {
            get_hex(bufaddr(vo_tmpb), 64);
        } else if tag == 'R' {
            let n = get_hex(rawb, RAW_CAP);
            do_block(num, n, r2);
            flush();
        } else {
            px_exit(4);
        }
    }
    if done == 0 {
        // the old loop's fuel (100000000 lines) ran out
        px_exit(70);
        return 0;
    }
    wvw(0);
    kv(1, n_blocks);
    kv(2, vt_n_valid);
    kv(3, vt_n_invalid);
    kv(4, vt_n_pending);
    kv(5, vt_n_final);
    kv(6, vt_n_finfail);
    kv(7, n_neg_ok);
    kv(8, n_neg);
    kv(9, n_miss_ok);
    kv(10, n_cert);
    kv(13, vt_n_baddig);
    kv(14, n_ptry);
    kv(15, n_pmatch);
    kv(17, n_phtry);
    kv(18, n_phmatch);
    kv(19, n_txtry);
    kv(20, n_txmatch);
    kv(21, vt_n_prop_tx);
    kv(22, vt_n_build_retry);
    kv(23, mp_n_in);
    kv(24, mp_n_dup);
    kv(25, mp_n_inc);
    kv(26, mp_n_bad);
    kv(27, mp_n_seen);
    kv(28, mp_n_strike);
    kv(29, vt_n_build_empty);
    kv(30, n_chtry);
    kv(31, n_chold);
    kv(32, vt_n_build_stale);
    kv(33, vt_n_build_gap);
    kv(34, vt_n_build_skip);
    kv(35, vt_n_build_cut);
    kv(36, vt_n_build_fee);
    kv(37, vt_n_build_time);
    kv(38, vt_n_build_expired);
    kv(39, vt_n_build_fallback);
    kv(40, n_pok);
    kv(41, n_swap);
    kv(42, n_refeed);
    kv(43, n_nctry);
    kv(44, n_ncsame);
    kv(45, n_dtry);
    kv(46, n_dbuilt);
    kv(47, n_dmatch);
    kv(48, vt_n_self);
    kv(49, vt_n_exec);
    kv(50, vt_n_cached);
    kv(51, vt_n_build_basefee);
    kv(52, st_jmax);
    kv(53, vt_n_rcw_hit);
    imp_px_summary();            // with TL_PAR only
    put('\n');
    // vo_ahead's counts: "clock <tried> <pending while ahead> <certified back>"
    put('c'); put('l'); put('o'); put('c'); put('k'); put(' ');
    put_num(n_atry); put(' ');
    put_num(n_apend); put(' ');
    put_num(n_aback);
    put('\n');
    put('b'); put('e'); put('n'); put('c'); put('h'); put(' '); put('l'); put('a'); put('g'); put('=');
    put_num(lag);
    vo_pct(bufaddr(vo_vt), vo_vn, 'v', 'f');
    vo_pct(bufaddr(vo_bt), vo_bn, 'b', 'd');
    vo_pct(bufaddr(vo_nt), vo_nn, 'n', 'v');
    put(' '); put('m'); put('s'); put('=');
    put_num(wsub(vo_us(), vo_t0) / 1000);
    put('\n');
    // node/pr_held.tl: "held <blocks marked> <entries marked> <selection
    // skips without a state read> <replay/expiry drops that read state>"
    put('h'); put('e'); put('l'); put('d'); put(' ');
    put_num(vt_n_mh_blk); put(' ');
    put_num(vt_n_mh_mark); put(' ');
    put_num(vt_n_mh_skip); put(' ');
    put_num(wsub(vt_n_build_expired, vt_n_mh_skip));
    put('\n');
    flush();
    return 0;
}

