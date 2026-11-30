// mc_v3: disk3's record table (src-tl/store/v3_rt.tl: one writer, forked
// readers through each entry's seqlock word and the shared header's
// epochs) under the model checker (src-tl/tests/mc.tl), the table's own
// code instrumented (tests/conc/v3.files). The run root builds the table
// with the real code (v3t_init, then v3t_afill / v3t_sfill of the keys
// resident at epoch 0, as the owner does before anything forks), and the
// participants are the owner (participant 0: the process that mapped the
// table, its handle set again as the owner's after the fork) and a forked
// reader (participant 1). Every schedule up to PB preemptions:
//
//   mc_v3 MODE NB EVICT NR VAR PB RUNS TOUT CANARY
//
// MODE a: accounts A and B, homes in the same index cell (16 cells), A
//     resident at epoch 0; the owner runs NB blocks, each writing both (B
//     filled from the store first: the owner's own miss), then
//     v3t_store_ahead, the store's block (v2_finalize: a model, below),
//     v3t_commit1, and with EVICT 1 an eviction pass of every clean entry.
//     The reader makes NR exact reads (B first, then A, ...) as
//     store/drivers/v3_rt_dst.tl rr_one and node/state_disk3_rd.tl
//     d3r_cacct do: pin (v3t_rd_epoch), v3t_rd_a, a torn copy read again,
//     a newer stamp re-pinned, a miss read from a store view taken after
//     the pin and kept only when v3t_rd_miss_ok holds.
// MODE s: slots of account A: X resident, Y never resident, A resident
//     with stored storage; block 1 destroys A (v3t_akill: the commit wipes
//     X, and Y, never resident, changes in the store only), block 2
//     recreates A and writes X. The reader reads Y, X, A, ... (v3t_rd_s,
//     v3t_rd_a).
// MODE l: the lagging reader (v3t_rd_lag_ok, node/state_disk3_rd.tl
//     TL_D3R_LAG, the stager's store behind the table): A and B resident
//     at epoch 0 (B one cell past A, both homed at A's cell); each block
//     writes B only; after its commit the stager's done epoch D moves to
//     b - 1 + (VAR & 1), and the owner's eviction keeps what changed at D + 1 or
//     later (v3t_evict_lim(D + 1)): VAR 0 evicts A while B, kept, shifts
//     back over A's cell (eviction's sequence); VAR 1 evicts both. D
//     reaches NB at the end. The reader pins without waiting, takes the
//     view at D, reads with v3t_rd_evseq / v3t_rd_lag_ok, and waits for
//     v3t_rd_lag_need's epoch when the rule refuses.
// MODE m: MODE s's slots read by the lagging reader (eviction's limit
//     D + 1 as in MODE l).
// MODE x: xe-owned entries (node/state_disk3_xe.tl; v3_rt.tl v3t_xo_*): A
//     and B resident at epoch 0; the owner marks A xe-owned
//     (v3t_xo_mark_a), runs NB xe blocks that write A in xe's arenas only
//     (v3t_store_ahead, the store's block, v3t_xe_commit: the entry stays
//     stale), then hands A back (v3t_xo_rel_a) with its final value. The
//     reader reads as MODE a: a marked entry is a miss the store answers.
// MODE y: MODE x with the lagging reader (the done epoch and eviction
//     after each xe commit as in MODE l).
// MODE f: a forked child of the owner (participant 1) instead of the
//     reader, on node/state_disk3.tl d3_rd's dispatch: in the owner
//     (v3t_isown 1) the read path fills its misses (v3t_afill with
//     v3t_own), else it takes the reader slot and reads as MODE a. VAR 1:
//     a fork site written later that evicts with its own token
//     (v3t_evict(v3t_own(9), ...)): v3t_own halts it (exit 92) before it
//     writes.
//
// VAR (bits): 1 MODE l / m / y: the done epoch one block further (see MODE
// l); MODE f: the evicting child; 2 the reader checks the index (checks 4
// and 5) after each read; 4 was a probe limit of 1 cell (v3t_amaxp,
// v3t_smaxp), so B (Y) lived in the overflow (v3t_st_*): since 6d57164e
// the indexes are bucketized cuckoo tables with no probe limit, and VAR 4
// changes nothing (the overflow behind both buckets is not explored yet).
//
// MODE c: no protocol: mv3_inst (check 6), that the bulk operations run
// through the hooks.
//
// Checks: 1 a resident value the reader took (v3t_rd_a / v3t_rd_s 1) is
// not the committed state at the epoch it pinned; 2 a miss the store
// answered and the rule kept is not; 3 the header's epochs out of order
// (the store's epoch, read between two reads of the table's, below the
// first or past the second + 1); 4 an index cell names an entry neither
// live nor busy while eviction's sequence stayed even and unchanged; 5 a
// live entry's stamp past the table's epoch + 1; 6 (MODE c) a bulk
// operation outside the hooks; 7 v3t_commit1 refused the block; 8 the
// harness's own epoch past its truth table; 9 a read that never ended.
// Every shared word has one writer (SW 1): the owner. The entries' value
// words are synchronization words here (a seqlock reads them under a race
// by design; checks 1 and 2 judge what it takes); the store's values are
// data (the reader reaches them through the store's epoch words).
//
// The store is a model, not v2: per epoch e and key k the committed value
// (store word 64 + 8 (4 e + k)), its newest finalized epoch (word 0: the
// owner writes block b's values, then b, between v3t_store_ahead and
// v3t_commit1) and the stager's done epoch (word 8, MODE l and m).

const MV3_SEED = 0x5EED0000C0FFEE01;
const MV3_NE = 8;                // epochs the truth table holds
const MV3_ACAP = 16;             // index cells (accounts and slots)

var mv3_mode: u64;
var mv3_nb: u64;
var mv3_evict: u64;
var mv3_nr: u64;
var mv3_var: u64;
var mv3_lag: u64;                // 1: MODE l and m
var mv3_slots: u64;              // 1: MODE s and m
var mv3_xe: u64;                 // 1: MODE x and y
var mv3_st: u64;                 // the store model (4096 bytes, shared)
var mv3_tr: [u64; 32];           // the committed state: tr[4 e + k]
var mv3_keys: [u8; 64];          // A at 0, B at 32 (20 bytes each)
var mv3_sl: [u8; 64];            // slots X at 0, Y at 32
var mv3_bal: [u8; 32];
var mv3_che: [u8; 32];
var mv3_cc: [u8; 32];
var mv3_val: [u8; 32];
var mv3_out: [u8; 128];
var mv3_o32: [u8; 32];
var mv3_arg: [u8; 16];

@trusted("mc harness: 1 when x0 == y0 and x1 == y1 (v3t_eq32's veq as words, tests/conc/v3.files)") fn mv3_eq2(x0: u64, y0: u64, x1: u64, y1: u64) -> u64 {
    if x0 == y0 && x1 == y1 {
        return 1;
    }
    return 0;
}

// v3t_r / v3t_w at a call site (tests/conc/v3.files): pages.tl's checks,
// then the hook with the caller's line.
@trusted("mc harness: pf_r64's check (i + 8 <= n, exit 95 otherwise), then the load hook at p + i") fn mv3_r(line: u64, p: u64, n: u64, i: u64) -> u64 {
    if i > n || n - i < 8 {
        exit(95);
    }
    return mc_ld64(line, p + i);
}

@trusted("mc harness: pf_w64's check (i + 8 <= n, exit 95 otherwise), then the store hook at p + i") fn mv3_w(line: u64, p: u64, n: u64, i: u64, v: u64) -> u64 {
    if i > n || n - i < 8 {
        exit(95);
    }
    mc_st64(line, p + i, v);
    return 0;
}

@trusted("mc harness: pf_zero's stores (n bytes at p: words, then the tail bytes) through the store hook with the caller's line") fn mv3_zero(line: u64, p: u64, n: u64) -> u64 {
    let i = 0;
    while i < n && n - i >= 8 && i < 4096 fuel 4096 {
        mc_st64(line, p + i, 0);
        i = i + 8;
    }
    while i < n && i < 4096 fuel 4096 {
        mc_st8(line, p + i, 0);
        i = i + 1;
    }
    return 0;
}

@trusted("mc harness: account key k (0 A, 1 B): 20 bytes in mv3_keys") fn mv3_ak(k: u64) -> u64 {
    return bufaddr(mv3_keys) + 32 * (k & 1);
}

@trusted("mc harness: slot key k (2 X, 3 Y): 32 bytes in mv3_sl") fn mv3_sk(k: u64) -> u64 {
    return bufaddr(mv3_sl) + 32 * (k & 1);
}

@trusted("mc harness: the truth table") fn mv3_t(e: u64, k: u64) -> u64 {
    if e >= MV3_NE || k >= 4 {
        mc_fail(8, e, k);
        return 0;
    }
    return mv3_tr[4 * e + k];
}

@trusted("mc harness: the store model's word of epoch e, key k") fn mv3_sw(e: u64, k: u64) -> u64 {
    if e >= MV3_NE || k >= 4 {
        mc_fail(8, e, k);
        return mv3_st + 64;
    }
    return mv3_st + 64 + 8 * (4 * e + k);
}

// The committed state of every epoch the owner makes (deterministic: the
// owner's blocks are fixed).
@trusted("mc harness: fills mv3_tr") fn mv3_truth() -> u64 {
    let e = 0;
    while e < MV3_NE fuel 8 {
        if mv3_slots == 1 {
            // A: nonce (0 absent); X, Y: slot values
            if e == 0 {
                mv3_tr[0] = 1;
                mv3_tr[2] = 5;
                mv3_tr[3] = 6;
            } else if e == 1 {
                mv3_tr[4] = 0;
                mv3_tr[6] = 0;
                mv3_tr[7] = 0;
            } else {
                mv3_tr[4 * e] = 1 + 10 * e;
                mv3_tr[4 * e + 2] = 31 + e;
                mv3_tr[4 * e + 3] = 0;
            }
        } else if mv3_xe == 1 {
            // A xe-owned and written by every xe block; B never written
            mv3_tr[4 * e] = 1 + 10 * e;
            mv3_tr[4 * e + 1] = 7;
        } else {
            mv3_tr[4 * e] = 1;
            if mv3_lag == 0 {
                mv3_tr[4 * e] = 1 + 10 * e;
            }
            mv3_tr[4 * e + 1] = 7 + 10 * e;
        }
        e = e + 1;
    }
    return 0;
}

// Balance (word 0) of nonce n: n * 1000 + 5, so a copy torn between the
// nonce and the balance shows.
@trusted("mc harness: the account's 32-byte inputs for nonce n") fn mv3_inputs(n: u64) -> u64 {
    let b = bufaddr(mv3_bal);
    store64(b, 0);
    if n != 0 {
        store64(b, n * 1000 + 5);
    }
    store64(b + 8, 0);
    store64(b + 16, 0);
    store64(b + 24, 0);
    let c = bufaddr(mv3_cc);
    store64(c, 0);
    store64(c + 8, 0);
    store64(c + 16, 0);
    store64(c + 24, 0);
    return 0;
}

@trusted("mc harness: a 32-byte slot value v") fn mv3_v32(v: u64) -> u64 {
    let b = bufaddr(mv3_val);
    store64(b, v);
    store64(b + 8, 0);
    store64(b + 16, 0);
    store64(b + 24, 0);
    return b;
}

// The owner's fill of account k from the store at epoch e (its own miss).
@trusted("mc harness: the owner's fill") fn mv3_afill(o: V3Own, k: u64, e: u64) -> u64 {
    let n = mv3_t(e, k);
    mv3_inputs(n);
    let ex = 0;
    if n != 0 {
        ex = 1;
    }
    let srne = 1;
    if mv3_slots == 1 {
        srne = 2;
    }
    return v3t_afill(o, mv3_ak(k), ex, n, bufaddr(mv3_bal), bufaddr(mv3_che), bufaddr(mv3_cc), srne);
}

@trusted("mc harness: the owner's account entry of k (filled from epoch e on a miss)") fn mv3_aent(o: V3Own, k: u64, e: u64) -> u64 {
    let f = v3t_afind(mv3_ak(k));
    if f != 0 {
        return f;
    }
    return mv3_afill(o, k, e);
}

@trusted("mc harness: the owner's slot entry of k (filled from epoch e on a miss)") fn mv3_sent(o: V3Own, a: u64, k: u64, e: u64) -> u64 {
    let f = v3t_sfind(mv3_ak(0), mv3_sk(k));
    if f != 0 {
        return f;
    }
    return v3t_sfill(o, a, mv3_ak(0), mv3_sk(k), mv3_v32(mv3_t(e, k)));
}

// Block b on the owner: its misses filled, its writes, the store ahead,
// the store's block (the model), the commit, the stager's done epoch and
// eviction.
@trusted("mc harness: the owner's block b on the real v3_rt code") fn mv3_block(b: u64) -> u64 {
    let o = v3t_own(0);
    let ea = 0;
    let eb = 0;
    let ex = 0;
    if mv3_slots == 1 {
        ea = mv3_aent(o, 0, b - 1);
        if b >= 2 {
            ex = mv3_sent(o, ea, 2, b - 1);
        }
    } else {
        if mv3_lag == 0 {
            ea = mv3_aent(o, 0, b - 1);
        }
        eb = mv3_aent(o, 1, b - 1);
    }
    let x = v3t_begin();
    if mv3_slots == 1 {
        if b == 1 {
            mv3_inputs(0);
            v3t_akill(o, ea, bufaddr(mv3_che));
        } else {
            let n = mv3_t(b, 0);
            mv3_inputs(n);
            v3t_aput(o, ea, 1, n, bufaddr(mv3_bal), bufaddr(mv3_che), bufaddr(mv3_cc));
            v3t_sput(o, ex, mv3_v32(mv3_t(b, 2)));
        }
    } else {
        if mv3_lag == 0 {
            let na = mv3_t(b, 0);
            mv3_inputs(na);
            v3t_aput(o, ea, 1, na, bufaddr(mv3_bal), bufaddr(mv3_che), bufaddr(mv3_cc));
        }
        let nb = mv3_t(b, 1);
        mv3_inputs(nb);
        v3t_aput(o, eb, 1, nb, bufaddr(mv3_bal), bufaddr(mv3_che), bufaddr(mv3_cc));
    }
    v3t_seal();
    v3t_store_ahead(o);
    // v2_finalize of block b (the model): its values, then its epoch
    let k = 0;
    while k < 4 fuel 4 {
        mc_hst(mv3_sw(b, k), mv3_t(b, k));
        k = k + 1;
    }
    mc_hst(mv3_st, b);
    if v3t_commit1(o, x) != 0 {
        mc_fail(7, b, x);
    }
    if mv3_lag == 1 {
        let d = b - 1 + (mv3_var & 1);
        mc_hst(mv3_st + 8, d);
        v3t_evict_lim(o, d + 1);
        v3t_evict(o, 0, 0);
    } else if mv3_evict == 1 {
        v3t_evict(o, 0, 0);
    }
    return 0;
}

// xe block b (MODE x and y; node/state_disk3_xe.tl, v3_rt_dst.tl
// rd_xe_commit): A, xe-owned, written in xe's arenas only; the store
// ahead, the store's block, v3t_xe_commit; with the lagging reader the
// stager's done epoch and eviction as in mv3_block.
@trusted("mc harness: the owner's xe block b on the real v3_rt code") fn mv3_xblock(b: u64) -> u64 {
    let o = v3t_own(0);
    v3t_store_ahead(o);
    let k = 0;
    while k < 4 fuel 4 {
        mc_hst(mv3_sw(b, k), mv3_t(b, k));
        k = k + 1;
    }
    mc_hst(mv3_st, b);
    v3t_xe_commit(o);
    if mv3_lag == 1 {
        let d = b - 1 + (mv3_var & 1);
        mc_hst(mv3_st + 8, d);
        v3t_evict_lim(o, d + 1);
        v3t_evict(o, 0, 0);
    }
    return 0;
}

@trusted("mc harness: the owner") fn mv3_owner() -> u64 {
    // the process that mapped the table (the run root did, before the
    // forks, as the node's owner does): its handle again
    pf_w64(v3t_wp(), 4096, 0, 1);
    let ea = 0;
    if mv3_xe == 1 {
        // xe takes A (v3t_xo_mark_a, between blocks)
        ea = v3t_afind(mv3_ak(0));
        v3t_xo_mark_a(v3t_own(0), ea);
    }
    let b = 1;
    while b <= mv3_nb && b < MV3_NE fuel 8 {
        if mv3_xe == 1 {
            mv3_xblock(b);
        } else {
            mv3_block(b);
        }
        b = b + 1;
    }
    if mv3_xe == 1 {
        // xe hands A back with its final committed value
        let n = mv3_t(mv3_nb, 0);
        mv3_inputs(n);
        v3t_xo_rel_a(v3t_own(0), ea, 1, n, bufaddr(mv3_bal), bufaddr(mv3_che), bufaddr(mv3_cc));
    }
    if mv3_lag == 1 {
        mc_hst(mv3_st + 8, mv3_nb);
    }
    return 0;
}

// Check 3: the store's epoch between the table's ev (read before) and the
// table's epoch read after it, + 1.
@trusted("mc harness") fn mv3_hdrchk(ev: u64) -> u64 {
    let h = v3t_hd();
    let s = mc_hld(h + 8);
    let a = mc_hld(h);
    if s < ev || s > a + 1 {
        mc_fail(3, ev * 1000000 + a, s);
    }
    return 0;
}

// Checks 4 and 5 over the cells of key k's home run (4 cells).
@trusted("mc harness: reads the index and entry words through the hooks") fn mv3_inv(k: u64) -> u64 {
    let h = v3t_hd();
    let s0 = mc_hld(h + 16);
    let six = 0;
    let hh = 0;
    if k >= 2 {
        six = 1;
        hh = v3t_shash(mv3_ak(0), mv3_sk(k));
    } else {
        hh = v3t_ahash(mv3_ak(k));
    }
    let i = 0;
    while i < 4 fuel 4 {
        let ci = (hh + i) & (MV3_ACAP - 1);
        let c = 0;
        if six == 1 {
            c = mc_hld(v3t_six + ci * 8);
        } else {
            c = mc_hld(v3t_aix + ci * 8);
        }
        if c == 0 {
            break;
        }
        let e = c & V3T_IDX;
        let w = 0;
        if six == 1 {
            w = mc_hld(v3t_sslab + (e - 1) * V3T_SE);
        } else {
            w = mc_hld(v3t_aslab + (e - 1) * V3T_AE);
        }
        let ep = mc_hld(h);
        let s1 = mc_hld(h + 16);
        if (w & (1 | V3T_BUSY)) == 0 && s0 == s1 && (s0 & 1) == 0 {
            mc_fail(4, ci, w);
        }
        if (w & 1) == 1 && (w >> V3T_STS) > ep + 1 {
            mc_fail(5, w >> V3T_STS, ep);
        }
        i = i + 1;
    }
    return 0;
}

// The reader's probe of key k at view ev: v3t_rd_a / v3t_rd_s's answer;
// its value (nonce or slot word 0) in mv3_out / mv3_o32.
@trusted("mc harness") fn mv3_probe(k: u64, ev: u64) -> u64 {
    if k >= 2 {
        return v3t_rd_s(mv3_ak(0), mv3_sk(k), bufaddr(mv3_o32), ev);
    }
    return v3t_rd_a(mv3_ak(k), bufaddr(mv3_out), ev);
}

// Checks 1: a value the probe took is the committed state at ev.
@trusted("mc harness") fn mv3_hit(k: u64, ev: u64) -> u64 {
    let want = mv3_t(ev, k);
    if k >= 2 {
        let v = load64(bufaddr(mv3_o32));
        if v != want {
            mc_fail(1, ev * 16 + k, v);
        }
        return 0;
    }
    let o = bufaddr(mv3_out);
    let ex = load64(o);
    let n = load64(o + 8);
    let bal = load64(o + 16);
    let wex = 0;
    let wbal = 0;
    if want != 0 {
        wex = 1;
        wbal = want * 1000 + 5;
    }
    if ex != wex || n != want || bal != wbal {
        mc_fail(1, ev * 16 + k, n * 1000000 + bal);
    }
    return 0;
}

// Check 2: a store answer the rule kept is the committed state at ev.
@trusted("mc harness") fn mv3_miss(k: u64, ev: u64, v: u64) -> u64 {
    if v != mv3_t(ev, k) {
        mc_fail(2, ev * 16 + k, v);
    }
    return 0;
}

// An exact read (node/state_disk3_rd.tl d3r_cacct, v3_rt_dst.tl rr_one).
@trusted("mc harness: the reader's read of key k") fn mv3_rd(k: u64) -> u64 {
    let ev = v3t_rd_epoch();
    mv3_hdrchk(ev);
    let t = 0;
    while t < 64 fuel 64 {
        let r = mv3_probe(k, ev);
        if r == 1 {
            return mv3_hit(k, ev);
        }
        if r == 2 {
            ev = v3t_rd_epoch();
        } else if r == 0 {
            // a store view taken after the pin: its newest epoch
            let s = mc_hld(mv3_st);
            let v = mc_hld(mv3_sw(s, k));
            if v3t_rd_miss_ok(ev) == 1 {
                return mv3_miss(k, ev, v);
            }
            ev = v3t_rd_epoch();
        }
        t = t + 1;
    }
    mc_fail(9, k, ev);
    return 0;
}

// A lagging read (TL_D3R_LAG: v3_rt_dst.tl rr_one_lag): the view at the
// stager's done epoch d.
@trusted("mc harness: the lagging reader's read of key k") fn mv3_rdlag(k: u64) -> u64 {
    let isl = 0;
    if k >= 2 {
        isl = 1;
    }
    let ev = v3t_rd_epoch();
    let d = mc_hld(mv3_st + 8);
    let t = 0;
    while t < 64 fuel 64 {
        let s0 = v3t_rd_evseq();
        v3t_rd_xo_clear();
        let r = mv3_probe(k, ev);
        if r == 1 {
            return mv3_hit(k, ev);
        }
        if r == 2 {
            ev = v3t_rd_epoch();
        } else if r == 0 {
            let v = mc_hld(mv3_sw(d, k));
            if v3t_rd_lag_ok(ev, d, d, s0, isl) == 1 {
                return mv3_miss(k, ev, v);
            }
            ev = v3t_rd_epoch();
            let need = v3t_rd_lag_need(ev, isl);
            let w = 0;
            while mc_hld(mv3_st + 8) < need && w < 4096 fuel 4096 {
                v3t_rd_nap();
                w = w + 1;
            }
            d = mc_hld(mv3_st + 8);
        }
        t = t + 1;
    }
    mc_fail(9, k, ev);
    return 0;
}

@trusted("mc harness: the reader's i-th key") fn mv3_key(i: u64) -> u64 {
    if mv3_slots == 1 {
        let s = i % 3;
        if s == 0 {
            return 3;
        }
        if s == 1 {
            return 2;
        }
        return 0;
    }
    return (i + 1) % 2;
}

@trusted("mc harness: the forked reader") fn mv3_reader() -> u64 {
    v3t_rdhold_set();
    let i = 0;
    while i < mv3_nr && i < 64 fuel 64 {
        let k = mv3_key(i);
        if mv3_lag == 1 {
            mv3_rdlag(k);
        } else {
            mv3_rd(k);
        }
        if (mv3_var & 2) != 0 {
            mv3_inv(k);
        }
        i = i + 1;
    }
    return 0;
}

// MODE f: a forked child of the owner on d3_rd's dispatch, or (VAR 1) a
// fork site written later that evicts with its own token.
@trusted("mc harness: a forked child") fn mv3_child() -> u64 {
    if (mv3_var & 1) == 1 {
        v3t_evict(v3t_own(9), 0, 0);
        return 0;
    }
    if v3t_isown() == 1 {
        // the owner's read path (node/state_disk3.tl d3_acct): a miss fills
        let o = v3t_own(1);
        mv3_aent(o, 1, 0);
        mv3_aent(o, 0, 0);
        return 0;
    }
    return mv3_reader();
}

@trusted("mc harness: the run root's setup with the real v3_rt code") fn mch_setup() -> u64 {
    v3t_nopop = 1;
    v3t_init(1);
    // tiny indexes (store/drivers/v3_rt_dst.tl's even seeds): A and B, and
    // X and Y, share their home cell
    v3t_acap = MV3_ACAP;
    v3t_amaxn = 12;
    v3t_scap = MV3_ACAP;
    v3t_smaxn = 12;
    // (VAR 4, the probe limit at 1 cell that put B (Y) in the overflow,
    // has no counterpart in the cuckoo index since 6d57164e)
    let o = v3t_own(0);
    let a = mv3_afill(o, 0, 0);
    if (mv3_lag == 1 || mv3_xe == 1) && mv3_slots == 0 {
        mv3_afill(o, 1, 0);
    }
    if mv3_slots == 1 {
        v3t_sfill(o, a, mv3_ak(0), mv3_sk(2), mv3_v32(mv3_t(0, 2)));
    }
    if mv3_lag == 1 {
        // the stager's view 0: eviction keeps what changed at 1 or later
        v3t_evict_lim(o, 1);
    }
    mv3_st = v3t_shm(4096);
    let k = 0;
    while k < 4 fuel 4 {
        store64(mv3_sw(0, k), mv3_t(0, k));
        k = k + 1;
    }
    // the regions: the header's words, the indexes, and the entries' words
    // a reader reads that change here: word 0, the keys, and of the
    // committed value exists, nonce and the balance's first word (an
    // account), the value's first word (a slot). The value words the
    // blocks never change (the balance's other words, the code hash, cc,
    // the storage mark, a slot value's other words) stay outside: raw
    // accesses, no scheduling points (each would add one per copy)
    let h = v3t_hd();
    mc_shared(h, 64);
    mc_shared(v3t_aix, MV3_ACAP * 8);
    mc_shared(v3t_six, MV3_ACAP * 8);
    let e = 0;
    while e < 4 fuel 4 {
        let p = v3t_aslab + e * V3T_AE;
        mc_shared(p, 8);
        mc_shared(p + 24, 24);
        mc_shared(p + 80, 24);
        e = e + 1;
    }
    e = 0;
    while e < 3 fuel 3 {
        let q = v3t_sslab + e * V3T_SE;
        mc_shared(q, 8);
        mc_shared(q + 32, 24);
        mc_shared(q + 64, 32);
        mc_shared(q + 128, 8);
        e = e + 1;
    }
    mc_shared(v3t_ast, 4096 * 8);
    mc_shared(v3t_sst, 4096 * 8);
    mc_shared(mv3_st, 64);
    mc_data(mv3_st + 64, 8 * 4 * MV3_NE);
    mc_shared(mv3_st + 2048, 64);
    return 0;
}

@trusted("mc harness") fn mch_np() -> u64 {
    return 2;
}

// MODE c: v3_rt.tl's four 32-byte bulk operations go through the hooks
// (tests/conc/v3.files's edits still match the file): a copy into a
// shared scratch stays in this process's store buffer (memory unchanged),
// and the compare, the zero test and the zeroing see the buffer. Check 6.
@trusted("mc harness: raw loads of the 64-byte scratch at word 256 of the store page, which setup registered") fn mv3_inst() -> u64 {
    let scr = mv3_st + 2048;
    let src = mv3_v32(1);
    store64(src + 8, 2);
    store64(src + 16, 3);
    store64(src + 24, 4);
    v3t_cp32(scr, 64, 0, src, 32, 0);
    if load64(scr) != 0 || load64(scr + 24) != 0 {
        mc_fail(6, 1, load64(scr));
    }
    if v3t_eq32(scr, 64, 0, src, 32, 0) != 1 {
        mc_fail(6, 2, 0);
    }
    if v3t_zero(scr) != 0 {
        mc_fail(6, 3, 0);
    }
    v3t_z32(scr, 64, 0);
    if v3t_zero(scr) != 1 {
        mc_fail(6, 4, 0);
    }
    mc_fence(0);
    return 0;
}

@trusted("mc harness") fn mch_proc(p: u64) -> u64 {
    if mv3_mode == 'c' {
        if p == 0 {
            return mv3_inst();
        }
        return 0;
    }
    if p == 0 {
        return mv3_owner();
    }
    if mv3_mode == 'f' {
        return mv3_child();
    }
    return mv3_reader();
}

// B (and Y) chosen so its home cell is A's (X's) in the 16-cell index.
@trusted("mc harness: the keys") fn mv3_mkkeys() -> u64 {
    let a = bufaddr(mv3_keys);
    let i = 0;
    while i < 64 fuel 64 {
        store8(a + i, 0);
        store8(bufaddr(mv3_sl) + i, 0);
        i = i + 1;
    }
    i = 0;
    while i < 20 fuel 20 {
        store8(a + i, 17 + i);
        store8(a + 32 + i, 101 + i);
        i = i + 1;
    }
    store8(bufaddr(mv3_sl) + 31, 1);
    store8(bufaddr(mv3_sl) + 63, 2);
    let ha = v3t_ahash(a) & (MV3_ACAP - 1);
    let j = 0;
    while (v3t_ahash(a + 32) & (MV3_ACAP - 1)) != ha && j < 4096 fuel 4096 {
        j = j + 1;
        store8(a + 32 + 19, j & 255);
        store8(a + 32 + 18, (j >> 8) & 255);
    }
    let hx = v3t_shash(a, bufaddr(mv3_sl)) & (MV3_ACAP - 1);
    j = 0;
    while (v3t_shash(a, bufaddr(mv3_sl) + 32) & (MV3_ACAP - 1)) != hx && j < 4096 fuel 4096 {
        j = j + 1;
        store8(bufaddr(mv3_sl) + 32 + 30, j & 255);
        store8(bufaddr(mv3_sl) + 32 + 29, (j >> 8) & 255);
    }
    // keccak of nothing (an absent account's code hash): its value does
    // not matter here, only that every write passes the same
    let c = bufaddr(mv3_che);
    store64(c, 0xC5D2460186F7233C);
    store64(c + 8, 0);
    store64(c + 16, 0);
    store64(c + 24, 0);
    return 0;
}

@trusted("the argv intrinsic: at most 12 bytes of argument 1 into the 16-byte mv3_arg; its length") fn mv3_argv1() -> u64 {
    return argv(1, mv3_arg, 0, 12);
}

fn main() -> u64 {
    if argc() < 2 || mv3_argv1() == 0 {
        return 2;
    }
    mv3_mode = mv3_arg[0];
    if mv3_mode != 'a' && mv3_mode != 's' && mv3_mode != 'l' && mv3_mode != 'm' && mv3_mode != 'f' && mv3_mode != 'x' && mv3_mode != 'y' && mv3_mode != 'c' {
        return 2;
    }
    if mv3_mode == 'x' || mv3_mode == 'y' {
        mv3_xe = 1;
    }
    if mv3_mode == 'y' {
        mv3_lag = 1;
    }
    if mv3_mode == 's' || mv3_mode == 'm' {
        mv3_slots = 1;
    }
    if mv3_mode == 'l' || mv3_mode == 'm' {
        mv3_lag = 1;
    }
    mv3_nb = mv3_argnum0(2, 1);
    mv3_evict = mv3_argnum(3, 0);
    mv3_nr = mv3_argnum0(4, 2);
    mv3_var = mv3_argnum(5, 0);
    let pb = mv3_argnum(6, 2);
    let runs = mv3_argnum0(7, 1000000);
    let tout = mv3_argnum(8, 0);
    v3t_canary = mv3_argnum(9, 0);
    if mv3_nb >= MV3_NE || (mv3_slots == 1 && mv3_nb > 2) {
        return 2;
    }
    st_seed_pin(MV3_SEED);
    v3t_keys(MV3_SEED);
    mv3_mkkeys();
    mv3_truth();
    mc_set_shard(mv_argnum(18, 0), mv_argnum(19, 1));
    let r = mc_explore(pb, runs, tout, 1);
    if mv_argnum(20, 0) == 1 {
        mc_dump_cov(3);
    }
    return r;
}

// Argument i, or d when absent; mv3_argnum0: also d when 0 (run.sh pads
// unused arguments with 0).
@trusted("mc harness") fn mv3_argnum(i: u64, d: u64) -> u64 {
    return mv_argnum(i, d);
}

@trusted("mc harness") fn mv3_argnum0(i: u64, d: u64) -> u64 {
    let v = mv_argnum(i, d);
    if v == 0 {
        return d;
    }
    return v;
}
